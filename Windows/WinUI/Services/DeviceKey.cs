using System.Security.Cryptography;
using System.Text;

namespace FreedomNetwork.Services;

/// <summary>
/// This computer's P-256 key. The public half goes to the server at sign-in, and each session
/// refresh is signed with the private half, so a copied refresh token is useless on another computer
/// (the server's device-bound sessions, the same scheme as the Android Keystore key).
/// </summary>
internal static class DeviceKey
{
    private const string FileName = "device-key.bin";
    private static ECDsa? _key;

    private static ECDsa Key
    {
        get
        {
            if (_key is not null) return _key;
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var stored = SecureStore.Read(FileName);
            if (stored is not null)
            {
                try
                {
                    key.ImportPkcs8PrivateKey(stored, out _);
                    return _key = key;
                }
                catch (Exception e)
                {
                    Log.Write("device key unreadable, making a new one: " + e.Message);
                    key.Dispose();
                    key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                }
            }
            SecureStore.Write(FileName, key.ExportPkcs8PrivateKey());
            return _key = key;
        }
    }

    /// <summary>X.509 SubjectPublicKeyInfo, base64, as the server expects.</summary>
    public static string PublicKeyBase64 => Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo());

    /// <summary>Signature for a refresh: DER ECDSA over SHA-256 of "freedom-refresh-v1\n{token}\n{ts}".</summary>
    public static (string Proof, long Ts) SignRefresh(string refreshToken)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var msg = Encoding.UTF8.GetBytes($"freedom-refresh-v1\n{refreshToken}\n{ts}");
        var sig = Key.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return (Convert.ToBase64String(sig), ts);
    }
}
