using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using APP_SETTINGS_KEY_GEN.Models;
using Microsoft.AspNetCore.Mvc;
using System.IO;
using System.Text.Encodings.Web;


namespace APP_SETTINGS_KEY_GEN.Controllers
{
    public class HomeController : Controller
    {
        private readonly ILogger<HomeController> _logger;

        public HomeController(ILogger<HomeController> logger)
        {
            _logger = logger;
        }

        public IActionResult Index()
        {
            OutputModel outputModel = new OutputModel();
            return View(outputModel);
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
        #region genereteAppSettings
        public class InputModel
        {
            [Required]
            public string? FolderPath { get; set; }
            public string? MVCEnviVar { get; set; }
            public string? APIEnviVar { get; set; }
            public string? ConString { get; set; }
            public string? TNSName { get; set; }
            public string? TNSDescriptor { get; set; }
        }

        public class OutputModel
        {
            public string? FolderPath { get; set; }
            public string? MvcEnvVar { get; set; }
            public string? ApiEnvVar { get; set; }
            public string? ConnectionString { get; set; }
            public string? TnsName { get; set; }
            public string? TnsDescriptor { get; set; }
            public string? PasswordPublicWeb { get; set; }
            public string? PasswordPvt { get; set; }
            public string? PasswordPublicMobile { get; set; }
            public string? PiiPubWeb { get; set; }
            public string? PiiPvtWeb { get; set; }
            public string? PiiPubMobile { get; set; }
            public string? CookieHashKey { get; set; }
            public string? JwtKey { get; set; }
            public string? TfaToken { get; set; }
            public string? ConEncString { get; set; }
            public string? TnsEncName { get; set; }
            public string? TnsEncDescriptor { get; set; }
            public string? MobileLoginCredKey { get; set; }
        }
        public class Jwt
        {
            public string? Key { get; set; }
            public string? Issuer { get; set; }
            public string? Audience { get; set; }
        }

        public class ConnectionString
        {
            public string? ConnectionNameHere { get; set; }
        }

        public class Ords
        {
            public string? TNSName { get; set; }
            public string? TNSDescriptor { get; set; }
        }

        public class Pas
        {
            public string? PASPK { get; set; }
        }

        public class JsonData
        {
            public string? MVCEnvironmentVariable { get; set; }
            public string? APIEnvironmentVariable { get; set; }
            public Pas? PPKService { get; set; }
            public string? MobilePWDPubKey { get; set; }
            public string? PWDPvtKey { get; set; }
            public string? PIIEncPubKey { get; set; }
            public string? PIIEncPvtKey { get; set; }
            public string? MobilePIIEncPubKey { get; set; }
            public string? CookieHashKey { get; set; }
            public Jwt? Jwt { get; set; }
            public string? TFADeviceTrustTokenEncryptKey { get; set; }
            public List<ConnectionString>? ConnectionStrings { get; set; }
            public Ords? OracleDataSource { get; set; }
            public string? MobileLoginCredKey {  get; set; }
        }

        [HttpPost]
        public IActionResult GenAppSettings(string folderPath, string mvcEnvVar, string apiEnvVar, string connectionString, string tnsName, string tnsDescriptor)
        {
            try
            {
                InputModel inputModels = new();
                OutputModel outputModels = new();
                inputModels.FolderPath = folderPath;
                outputModels.FolderPath = folderPath;
                if (string.IsNullOrEmpty(mvcEnvVar))
                {
                    string tempMVCEnvi = GenerateRandomKey();
                    inputModels.MVCEnviVar = JsonSerializer.Deserialize<string>($"\"{tempMVCEnvi}\"");
                    outputModels.MvcEnvVar = inputModels.MVCEnviVar;
                }
                else
                {
                    mvcEnvVar = JsonSerializer.Deserialize<string>($"\"{mvcEnvVar}\"");
                    inputModels.MVCEnviVar = mvcEnvVar;
                    outputModels.MvcEnvVar = mvcEnvVar;
                }
                if (string.IsNullOrEmpty(apiEnvVar))
                {
                    string tempAPIEnvi = GenerateRandomKey();
                    inputModels.APIEnviVar = JsonSerializer.Deserialize<string>($"\"{tempAPIEnvi}\"");
                    outputModels.ApiEnvVar = inputModels.APIEnviVar;
                }
                else
                {
                    apiEnvVar = JsonSerializer.Deserialize<string>($"\"{apiEnvVar}\"");
                    inputModels.APIEnviVar = apiEnvVar;
                    outputModels.ApiEnvVar = apiEnvVar;
                }
                if (!string.IsNullOrEmpty(connectionString))
                {
                    inputModels.ConString = connectionString;
                    outputModels.ConnectionString = connectionString;
                    outputModels.ConEncString = GetEncryptedValue(inputModels.APIEnviVar, connectionString);
                }
                if (!string.IsNullOrEmpty(tnsName))
                {
                    inputModels.TNSName = tnsName;
                    outputModels.TnsName = tnsName;
                    outputModels.TnsEncName = GetEncryptedValue(inputModels.APIEnviVar, tnsName);
                }
                if (!string.IsNullOrEmpty(tnsDescriptor))
                {
                    inputModels.TNSDescriptor = tnsDescriptor;
                    outputModels.TnsDescriptor = tnsDescriptor;
                    outputModels.TnsEncDescriptor = GetEncryptedValue(inputModels.APIEnviVar, tnsDescriptor);
                }
                if (!string.IsNullOrEmpty(inputModels.MVCEnviVar) && !string.IsNullOrEmpty(inputModels.APIEnviVar))
                {
                    var KeySize = 1024;
                    using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(KeySize))
                    {
                        string webAppPubKey = rsa.ToXmlString(false);
                        string privateKey = rsa.ToXmlString(true);
                        string PubKey = RSAKeysToPEM.GetPublicPEM(rsa);
                        string formatedmobileAppPubKey = FormatMobPubKey(PubKey);
                        string apiPrivateKey = rsa.ToXmlString(true);
                        string formatedPrivateKey = apiPrivateKey.Replace(Environment.NewLine, "");
                        string webPubEncKey = formatedmobileAppPubKey;
                        if (webPubEncKey.Split("|")[0] != "Error")
                        {
                            outputModels.PasswordPublicWeb = webPubEncKey;
                            outputModels.PasswordPublicMobile = formatedmobileAppPubKey;
                        }
                        else
                        {
                            outputModels.PasswordPublicWeb = "";
                            //HttpContext.Session.SetString("ErrorMVCVarPassword", "Please Enter MVC Server Environment Variable");
                        }
                        string formatedEncPrivateKey = GetEncryptedValue(inputModels.APIEnviVar, formatedPrivateKey);
                        if (formatedEncPrivateKey.Split("|")[0] != "Error")
                        {
                            outputModels.PasswordPvt = formatedEncPrivateKey;
                            //HttpContext.Session.SetString("webAppPWDPrivateKey", formatedEncPrivateKey);
                        }
                    }
                }
                if (!string.IsNullOrEmpty(inputModels.MVCEnviVar) && !string.IsNullOrEmpty(inputModels.APIEnviVar))
                {
                    var KeySize = 1024;
                    using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(KeySize))
                    {
                        string webAppPubKey = rsa.ToXmlString(false);
                        string privateKey = rsa.ToXmlString(true);
                        string PubKey = RSAKeysToPEM.GetPublicPEM(rsa);
                        string formatedmobileAppPubKey = FormatMobPubKey(PubKey);
                        string apiPrivateKey = rsa.ToXmlString(true);
                        string formatedPrivateKey = apiPrivateKey.Replace(Environment.NewLine, "");
                        string webPubEncKey = GetEncryptedValue(inputModels.MVCEnviVar, webAppPubKey);
                        if (webPubEncKey.Split("|")[0] != "Error")
                        {
                            outputModels.PiiPubWeb = webPubEncKey;
                            outputModels.PiiPubMobile = formatedmobileAppPubKey;
                        }
                        else
                        {
                            outputModels.PiiPubWeb = "";
                            //HttpContext.Session.SetString("ErrorMVCVarPassword", "Please Enter MVC Server Environment Variable");
                        }
                        string formatedEncPrivateKey = GetEncryptedValue(inputModels.APIEnviVar, formatedPrivateKey);
                        if (formatedEncPrivateKey.Split("|")[0] != "Error")
                        {
                            outputModels.PiiPvtWeb = formatedEncPrivateKey;
                            //HttpContext.Session.SetString("webAppPWDPrivateKey", formatedEncPrivateKey);
                        }
                    }
                }
                if (!string.IsNullOrEmpty(inputModels.MVCEnviVar))
                {
                    string hashKey = GenerateRandomKey();
                    string encHashKey = GetEncryptedValue(inputModels.MVCEnviVar, hashKey);
                    if (encHashKey.Split("|")[0] != "Error")
                    {
                        outputModels.CookieHashKey = encHashKey;
                        //HttpContext.Session.SetString("CookieHashKey", encHashKey);
                    }
                    else
                    {
                        outputModels.CookieHashKey = "";
                        //HttpContext.Session.SetString("CookieHashKey", "");
                        //HttpContext.Session.SetString("ErrorMVCVarCookie", "Please enter MVC Server Environment Variable");
                    }
                }
                if (!string.IsNullOrEmpty(inputModels.APIEnviVar))
                {
                    string jwtKey = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
                    string encJwtKey = GetEncryptedValue(inputModels.APIEnviVar, jwtKey);
                    if (encJwtKey.Split("|")[0] != "Error")
                    {
                        outputModels.JwtKey = encJwtKey;
                        //HttpContext.Session.SetString("JWTKey", encJwtKey);
                    }
                    else
                    {
                        outputModels.JwtKey = "";
                        //HttpContext.Session.SetString("JWTKey", "");
                        //HttpContext.Session.SetString("ErrorAPIVarJWT", "Please enter API Server Environment Variable");
                    }
                }
                if (!string.IsNullOrEmpty(inputModels.APIEnviVar))
                {
                    var TFADeviceTrustTokenEncryptKey = string.Empty;
                    using (Aes aesAlgorithm = Aes.Create())
                    {
                        aesAlgorithm.KeySize = 256;
                        aesAlgorithm.GenerateKey();
                        aesAlgorithm.GenerateIV();
                        aesAlgorithm.GenerateKey();
                        string key = Convert.ToBase64String(aesAlgorithm.Key);
                        string iv = Convert.ToBase64String(aesAlgorithm.IV);
                        TFADeviceTrustTokenEncryptKey = key + "|" + iv;
                        string encTFAToken = GetEncryptedValue(inputModels.APIEnviVar, TFADeviceTrustTokenEncryptKey);
                        if (encTFAToken.Split("|")[0] != "Error")
                        {
                            outputModels.TfaToken = encTFAToken;
                            //HttpContext.Session.SetString("TFATokenKey", encTFAToken);
                        }
                        else
                        {
                            outputModels.TfaToken = "";
                            //HttpContext.Session.SetString("TFATokenKey", "");
                            //HttpContext.Session.SetString("ErrorAPIVarTFA", "Please enter API Server Environment Variable");
                        }

                    }
                }
                var jwt = new Jwt
                {
                    Key = outputModels.JwtKey,
                    Issuer = "Enter Issuer here",
                    Audience = "Enter Audience here"
                };

                var connStringList = new List<ConnectionString>
                {
                    new ConnectionString { ConnectionNameHere = outputModels.ConEncString }
                };

                var ords = new Ords
                {
                    TNSName = outputModels.TnsEncName,
                    TNSDescriptor = outputModels.TnsEncDescriptor
                };

                var pas = new Pas { PASPK = outputModels.PasswordPublicWeb };
                var data = new JsonData
                {
                    MVCEnvironmentVariable = outputModels.MvcEnvVar,
                    APIEnvironmentVariable = outputModels.ApiEnvVar,
                    MobilePWDPubKey = outputModels.PasswordPublicMobile,
                    PPKService = pas,
                    PWDPvtKey = outputModels.PasswordPvt,
                    MobilePIIEncPubKey = outputModels.PiiPubMobile,
                    PIIEncPubKey = outputModels.PiiPubWeb,
                    PIIEncPvtKey = outputModels.PiiPvtWeb,
                    CookieHashKey = outputModels.CookieHashKey,
                    Jwt = jwt,
                    TFADeviceTrustTokenEncryptKey = outputModels.TfaToken,
                    ConnectionStrings = connStringList,
                    OracleDataSource = ords,
                    MobileLoginCredKey = outputModels.MobileLoginCredKey,
                };

                var options = new JsonSerializerOptions
                {
                    Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                    WriteIndented = false
                };

                string jsonString = JsonSerializer.Serialize(data, options);
                string filelPath = outputModels.FolderPath;

                // Check if the folder path is empty
                if (string.IsNullOrEmpty(filelPath))
                {
                    // Set failPath to the browser's default download location
                    filelPath = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) + @"\Downloads";
                }

                string timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                string fileName = $"App_Settings_{timestamp}.json";
                string fullPath = Path.Combine(filelPath, fileName);
                System.IO.File.WriteAllText(fullPath, jsonString);

                TempData["Message"] = "JSON file is generated !";
                return View("Index", outputModels);
            }
            catch (Exception ex)
            {
                return null;
            }
        }
        [HttpPost]
        public IActionResult ClearFields()
        {

            var outputModel = new OutputModel
            {
                FolderPath = null,
                MvcEnvVar = null,
                ApiEnvVar = null,
                ConnectionString = null,
                TnsName = null,
                TnsDescriptor = null,
                PasswordPublicWeb = null,
                PasswordPvt = null,
                PasswordPublicMobile = null,
                PiiPubWeb = null,
                PiiPvtWeb = null,
                PiiPubMobile = null,
                CookieHashKey = null,
                JwtKey = null,
                TfaToken = null,
                ConEncString = null,
                TnsEncName = null,
                TnsEncDescriptor = null
            };
            return View("Index", outputModel);
        }
        #endregion
        #region functions
        public static string GenerateRandomKey()
        {
            using (Aes aesAlgorithm = Aes.Create())
            {
                aesAlgorithm.KeySize = 256;
                aesAlgorithm.GenerateKey();

                string keyBase64 = Convert.ToBase64String(aesAlgorithm.Key);
                return keyBase64;
            }
        }
        public static string GetEncryptedValue(string EncryptionKey, string AppSettingsValue)
        {
            try
            {
                bool isBase64 = true;
                if (!string.IsNullOrEmpty(EncryptionKey))
                {
                    if (!string.IsNullOrEmpty(AppSettingsValue))
                    {
                        try
                        {
                            Convert.FromBase64String(EncryptionKey.Trim());
                            isBase64 = true;
                        }
                        catch (Exception exp)
                        {
                            return "Error|Base64";
                        }
                        if (isBase64)
                        {
                            var EncryptedVal = AppSetingsValEncrypt(EncryptionKey.Trim(), AppSettingsValue.Trim());
                            if (!string.IsNullOrEmpty(EncryptedVal))
                            {
                                return EncryptedVal;
                            }
                            else
                            {
                                return "Error|Encryption";
                            }
                        }
                        else
                        {
                            return "Error|Base64";
                        }
                    }
                    else
                    {
                        return "Error|Input";
                    }
                }
                else
                {
                    return "Error|Input";
                }
            }
            catch (Exception ex)
            {
                return "Error|Exception";
            }
        }
        public static string AppSetingsValEncrypt(string ENCRYPTION_KEY, string InputString)
        {
            try
            {
                if (!string.IsNullOrEmpty(ENCRYPTION_KEY))
                {
                    string outEncryptedVal = string.Empty;
                    Aes aes = Aes.Create();
                    ICryptoTransform encryptor;
                    ICryptoTransform decryptor;
                    byte[]? encryptedData;
                    string? decryptedData;
                    aes.Key = Convert.FromBase64String(ENCRYPTION_KEY);
                    aes.IV = Convert.FromBase64String(Convert.ToBase64String(new byte[16]));
                    encryptor = aes.CreateEncryptor();
                    decryptor = aes.CreateDecryptor();
                    if (!string.IsNullOrEmpty(InputString))
                    {
                        MemoryStream ms = new MemoryStream();
                        CryptoStream cs = new CryptoStream(ms, encryptor, CryptoStreamMode.Write);
                        using (StreamWriter sw = new StreamWriter(cs))
                        {
                            sw.Write(InputString);
                        }
                        outEncryptedVal = Convert.ToBase64String(ms.ToArray());
                    }
                    return outEncryptedVal;
                }
                else
                {
                    throw new ArgumentException("Encryption key cannot be empty or null.");
                }
            }
            catch (Exception ex)
            {
                return null;
            }
        }
        // To convert the RSA keys from XML to PEM format
        public static class RSAKeysToPEM
        {
            public static System.String GetPrivatePEM(RSACryptoServiceProvider csp)
            {
                TextWriter outputStream = new StringWriter();

                if (csp.PublicOnly) throw new ArgumentException("CSP does not contain a private key", "csp");
                var parameters = csp.ExportParameters(true);
                using (var stream = new MemoryStream())
                {
                    var writer = new BinaryWriter(stream);
                    writer.Write((byte)0x30); // SEQUENCE
                    using (var innerStream = new MemoryStream())
                    {
                        var innerWriter = new BinaryWriter(innerStream);
                        EncodeIntegerBigEndian(innerWriter, new byte[] { 0x00 }); // Version
                        EncodeIntegerBigEndian(innerWriter, parameters.Modulus);
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent);
                        EncodeIntegerBigEndian(innerWriter, parameters.D);
                        EncodeIntegerBigEndian(innerWriter, parameters.P);
                        EncodeIntegerBigEndian(innerWriter, parameters.Q);
                        EncodeIntegerBigEndian(innerWriter, parameters.DP);
                        EncodeIntegerBigEndian(innerWriter, parameters.DQ);
                        EncodeIntegerBigEndian(innerWriter, parameters.InverseQ);
                        var length = (int)innerStream.Length;
                        EncodeLength(writer, length);
                        writer.Write(innerStream.GetBuffer(), 0, length);
                    }

                    var base64 = Convert.ToBase64String(stream.GetBuffer(), 0, (int)stream.Length).ToCharArray();
                    outputStream.WriteLine("-----BEGIN RSA PRIVATE KEY-----");
                    // Output as Base64 with lines chopped at 64 characters
                    for (var i = 0; i < base64.Length; i += 64)
                    {
                        outputStream.WriteLine(base64, i, Math.Min(64, base64.Length - i));
                    }
                    outputStream.WriteLine("-----END RSA PRIVATE KEY-----");
                }

                return outputStream.ToString();
            }

            public static System.String GetPublicPEM(RSACryptoServiceProvider csp)
            {
                TextWriter outputStream = new StringWriter();

                var parameters = csp.ExportParameters(false);
                using (var stream = new MemoryStream())
                {
                    var writer = new BinaryWriter(stream);
                    writer.Write((byte)0x30); // SEQUENCE
                    using (var innerStream = new MemoryStream())
                    {
                        var innerWriter = new BinaryWriter(innerStream);
                        EncodeIntegerBigEndian(innerWriter, new byte[] { 0x00 }); // Version
                        EncodeIntegerBigEndian(innerWriter, parameters.Modulus);
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent);

                        //All Parameter Must Have Value so Set Other Parameter Value Whit Invalid Data  (for keeping Key Structure  use "parameters.Exponent" value for invalid data)
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent); // instead of parameters.D
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent); // instead of parameters.P
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent); // instead of parameters.Q
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent); // instead of parameters.DP
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent); // instead of parameters.DQ
                        EncodeIntegerBigEndian(innerWriter, parameters.Exponent); // instead of parameters.InverseQ

                        var length = (int)innerStream.Length;
                        EncodeLength(writer, length);
                        writer.Write(innerStream.GetBuffer(), 0, length);
                    }

                    var base64 = Convert.ToBase64String(stream.GetBuffer(), 0, (int)stream.Length).ToCharArray();
                    outputStream.WriteLine("-----BEGIN PUBLIC KEY-----");
                    // Output as Base64 with lines chopped at 64 characters
                    for (var i = 0; i < base64.Length; i += 64)
                    {
                        outputStream.WriteLine(base64, i, Math.Min(64, base64.Length - i));
                    }
                    outputStream.WriteLine("-----END PUBLIC KEY-----");

                    return outputStream.ToString();
                }
            }

            private static void EncodeLength(BinaryWriter stream, int length)
            {
                if (length < 0) throw new ArgumentOutOfRangeException("length", "Length must be non-negative");
                if (length < 0x80)
                {
                    // Short form
                    stream.Write((byte)length);
                }
                else
                {
                    // Long form
                    var temp = length;
                    var bytesRequired = 0;
                    while (temp > 0)
                    {
                        temp >>= 8;
                        bytesRequired++;
                    }
                    stream.Write((byte)(bytesRequired | 0x80));
                    for (var i = bytesRequired - 1; i >= 0; i--)
                    {
                        stream.Write((byte)(length >> (8 * i) & 0xff));
                    }
                }
            }

            private static void EncodeIntegerBigEndian(BinaryWriter stream, byte[] value, bool forceUnsigned = true)
            {
                stream.Write((byte)0x02); // INTEGER
                var prefixZeros = 0;
                for (var i = 0; i < value.Length; i++)
                {
                    if (value[i] != 0) break;
                    prefixZeros++;
                }
                if (value.Length - prefixZeros == 0)
                {
                    EncodeLength(stream, 1);
                    stream.Write((byte)0);
                }
                else
                {
                    if (forceUnsigned && value[prefixZeros] > 0x7f)
                    {
                        // Add a prefix zero to force unsigned if the MSB is 1
                        EncodeLength(stream, value.Length - prefixZeros + 1);
                        stream.Write((byte)0);
                    }
                    else
                    {
                        EncodeLength(stream, value.Length - prefixZeros);
                    }
                    for (var i = prefixZeros; i < value.Length; i++)
                    {
                        stream.Write(value[i]);
                    }
                }
            }
        }

        // To format the public key for mobile app
        private string FormatMobPubKey(string mobileAppPubKey)
        {
            string[] lines = mobileAppPubKey.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length >= 3 && lines[0].StartsWith("-----") && lines[lines.Length - 1].StartsWith("-----"))
            {
                mobileAppPubKey = string.Join("\n", lines.Skip(1).Take(lines.Length - 2));
            }
            return mobileAppPubKey.Replace(Environment.NewLine, "");
        }
        #endregion
    }
}
