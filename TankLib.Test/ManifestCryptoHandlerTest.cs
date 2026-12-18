using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using TACTLib;
using TACTLib.Core.Product.Tank;
using TACTLib.Core.Product.Tank.CMF;
using TACTLib.Core.Product.Tank.TRG;
using TACTLib.Exceptions;

namespace TankLib.Test
{
    [TestClass]
    public class ManifestCryptoHandlerTest
    {
        [TestMethod]
        public void TestCmfHotfix156318Uses155905Proc()
        {
            const string manifestName = "Win_SPWin_RDEV_LenUS_E.cmf";
            var header = new ContentManifestFile.CMFHeader
            {
                m_buildVersion = 156318,
                m_dataCount = 42000
            };

            ManifestCryptoHandler.GenerateKeyIV(manifestName, "CMF", header, header.m_buildVersion, TACTProduct.Overwatch, out var key, out var iv);

            var expectedProc = new ProCMF_155905();
            var digest = SHA1.HashData(Encoding.ASCII.GetBytes(manifestName));
            var expectedKey = expectedProc.Key(header, 32);
            var expectedIv = expectedProc.IV(header, digest, 16);

            Assert.IsTrue(expectedKey.SequenceEqual(key), "CMF key for 156318 did not match ProCMF_155905.");
            Assert.IsTrue(expectedIv.SequenceEqual(iv), "CMF IV for 156318 did not match ProCMF_155905.");
        }

        [TestMethod]
        public void TestTrgHotfix156318Uses155905Proc()
        {
            const string manifestName = "Win_SPWin_RDEV_E.trg";
            var header = new ResourceGraph.TRGHeader
            {
                m_buildVersion = 156318,
                m_packageCount = 1234
            };

            ManifestCryptoHandler.GenerateKeyIV(manifestName, "TRG", header, header.m_buildVersion, TACTProduct.Overwatch, out var key, out var iv);

            var expectedProc = new ProTRG_155905();
            var digest = SHA1.HashData(Encoding.ASCII.GetBytes(manifestName));
            var expectedKey = expectedProc.Key(header, 32);
            var expectedIv = expectedProc.IV(header, digest, 16);

            Assert.IsTrue(expectedKey.SequenceEqual(key), "TRG key for 156318 did not match ProTRG_155905.");
            Assert.IsTrue(expectedIv.SequenceEqual(iv), "TRG IV for 156318 did not match ProTRG_155905.");
        }

        [TestMethod]
        public void TestExistingBuild155905Preserved()
        {
            const string cmfName = "Win_SPWin_RDEV_LenUS_E.cmf";
            var cmfHeader = new ContentManifestFile.CMFHeader
            {
                m_buildVersion = 155905,
                m_dataCount = 42000
            };

            ManifestCryptoHandler.GenerateKeyIV(cmfName, "CMF", cmfHeader, cmfHeader.m_buildVersion, TACTProduct.Overwatch, out var cmfKey, out var cmfIv);

            var cmfProc = new ProCMF_155905();
            var cmfDigest = SHA1.HashData(Encoding.ASCII.GetBytes(cmfName));
            Assert.IsTrue(cmfProc.Key(cmfHeader, 32).SequenceEqual(cmfKey), "CMF key for 155905 changed.");
            Assert.IsTrue(cmfProc.IV(cmfHeader, cmfDigest, 16).SequenceEqual(cmfIv), "CMF IV for 155905 changed.");

            const string trgName = "Win_SPWin_RDEV_E.trg";
            var trgHeader = new ResourceGraph.TRGHeader
            {
                m_buildVersion = 155905,
                m_packageCount = 1234
            };

            ManifestCryptoHandler.GenerateKeyIV(trgName, "TRG", trgHeader, trgHeader.m_buildVersion, TACTProduct.Overwatch, out var trgKey, out var trgIv);

            var trgProc = new ProTRG_155905();
            var trgDigest = SHA1.HashData(Encoding.ASCII.GetBytes(trgName));
            Assert.IsTrue(trgProc.Key(trgHeader, 32).SequenceEqual(trgKey), "TRG key for 155905 changed.");
            Assert.IsTrue(trgProc.IV(trgHeader, trgDigest, 16).SequenceEqual(trgIv), "TRG IV for 155905 changed.");
        }

        [TestMethod]
        public void TestUnsupportedBuildVersionStillThrows()
        {
            var previousFallback = ManifestCryptoHandler.AttemptFallbackManifests;
            ManifestCryptoHandler.AttemptFallbackManifests = false;
            try
            {
                var cmfHeader = new ContentManifestFile.CMFHeader { m_buildVersion = 156319, m_dataCount = 100 };
                var cmfThrew = false;
                try
                {
                    ManifestCryptoHandler.GenerateKeyIV("Win_SPWin_RDEV_LenUS_E.cmf", "CMF", cmfHeader, cmfHeader.m_buildVersion, TACTProduct.Overwatch, out _, out _);
                }
                catch (UnsupportedBuildVersionException)
                {
                    cmfThrew = true;
                }
                Assert.IsTrue(cmfThrew, "Expected UnsupportedBuildVersionException for unregistered CMF build 156319.");

                var trgHeader = new ResourceGraph.TRGHeader { m_buildVersion = 156319, m_packageCount = 100 };
                var trgThrew = false;
                try
                {
                    ManifestCryptoHandler.GenerateKeyIV("Win_SPWin_RDEV_E.trg", "TRG", trgHeader, trgHeader.m_buildVersion, TACTProduct.Overwatch, out _, out _);
                }
                catch (UnsupportedBuildVersionException)
                {
                    trgThrew = true;
                }
                Assert.IsTrue(trgThrew, "Expected UnsupportedBuildVersionException for unregistered TRG build 156319.");
            }
            finally
            {
                ManifestCryptoHandler.AttemptFallbackManifests = previousFallback;
            }
        }
    }
}
