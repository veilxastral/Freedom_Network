using System.Runtime.InteropServices;

namespace FreedomNetwork.Services;

/// <summary>
/// Files only this Windows user can read: DPAPI (CryptProtectData) in the current-user scope,
/// the same protection the earlier Windows app used for its tokens.
/// </summary>
internal static class SecureStore
{
    private static readonly byte[] Entropy = "freedom-network-winui-v1"u8.ToArray();

    public static void Write(string name, byte[] plain)
    {
        Directory.CreateDirectory(Log.Folder);
        var path = Path.Combine(Log.Folder, name);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, Protect(plain));
        File.Move(tmp, path, overwrite: true);
    }

    public static byte[]? Read(string name)
    {
        var path = Path.Combine(Log.Folder, name);
        if (!File.Exists(path)) return null;
        try
        {
            return Unprotect(File.ReadAllBytes(path));
        }
        catch (Exception e)
        {
            Log.Write($"secure read failed for {name}: {e.Message}");
            return null;
        }
    }

    public static void Delete(string name)
    {
        try { File.Delete(Path.Combine(Log.Folder, name)); }
        catch (Exception e) { Log.Write($"secure delete failed for {name}: {e.Message}"); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Size;
        public IntPtr Data;
    }

    private const int CryptProtectUiForbidden = 0x1;

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(ref DataBlob dataIn, string? description, ref DataBlob entropy,
        IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description, ref DataBlob entropy,
        IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr mem);

    private static byte[] Protect(byte[] plain) => Run(plain, protect: true);

    private static byte[] Unprotect(byte[] blob) => Run(blob, protect: false);

    private static byte[] Run(byte[] input, bool protect)
    {
        var inHandle = GCHandle.Alloc(input, GCHandleType.Pinned);
        var entHandle = GCHandle.Alloc(Entropy, GCHandleType.Pinned);
        try
        {
            var dataIn = new DataBlob { Size = input.Length, Data = inHandle.AddrOfPinnedObject() };
            var entropy = new DataBlob { Size = Entropy.Length, Data = entHandle.AddrOfPinnedObject() };
            var ok = protect
                ? CryptProtectData(ref dataIn, "Freedom Network", ref entropy, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out var dataOut)
                : CryptUnprotectData(ref dataIn, IntPtr.Zero, ref entropy, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out dataOut);
            if (!ok) throw new InvalidOperationException("DPAPI error " + Marshal.GetLastWin32Error());
            try
            {
                var result = new byte[dataOut.Size];
                Marshal.Copy(dataOut.Data, result, 0, dataOut.Size);
                return result;
            }
            finally
            {
                LocalFree(dataOut.Data);
            }
        }
        finally
        {
            inHandle.Free();
            entHandle.Free();
        }
    }
}
