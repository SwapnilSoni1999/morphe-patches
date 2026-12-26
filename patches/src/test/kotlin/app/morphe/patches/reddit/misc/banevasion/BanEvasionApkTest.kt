package app.morphe.patches.reddit.misc.banevasion

import app.morphe.patcher.Patcher
import app.morphe.patcher.PatcherConfig
import app.morphe.patcher.dex.DexVerifier
import app.morphe.patcher.dex.SdkDexVerifier
import app.morphe.patcher.extensions.InstructionExtensions.instructions
import app.morphe.patcher.patch.patch
import app.morphe.patcher.util.getReference
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Requires the original Reddit 2026.49.0 APK; fixture APKs are not committed.
 * ./gradlew :patches:test --tests '*BanEvasionApkTest' -PredditBanEvasionApk=/path/base.apk
 * Set ANDROID_HOME or ANDROID_SDK_ROOT to an SDK containing build-tools.
 */
class BanEvasionApkTest {
    @Test
    fun `all reporting hooks match uniquely and produce valid Android dex`() {
        val path = System.getProperty("redditBanEvasionApk")
        assumeTrue(!path.isNullOrBlank()) { "Pass -PredditBanEvasionApk=/path/to/original/2026.49.0.apk" }
        val apk = File(path!!).canonicalFile
        assertTrue(apk.isFile, "Missing target APK: $apk")
        val sdkPath = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
        assumeTrue(!sdkPath.isNullOrBlank()) { "An Android SDK is required for DEX verification" }
        val sdk = File(sdkPath!!)
        assertTrue(sdk.resolve("build-tools").isDirectory)

        val checks = patch {
            dependsOn(banEvasionPatch)
            execute {
                val firstCall = AttachProfileFingerprint.method.instructions.first().getReference<MethodReference>()
                assertEquals(ANDROID_PROFILE, firstCall?.definingClass)
                assertEquals("initialize", firstCall?.name)
                assertProfileField(AndroidIdSupplierFingerprint.method, "ANDROID_ID")
                assertProfileField(InstallationIdFingerprint.method, "INSTALL_ID")
                assertProfileField(HardwareReportConstructorFingerprint.method, "RAM_KB")
                assertProfileCall(SessionStateConstructorFingerprint.method, "incognito")
                assertProfileCall(RestoredIncognitoIdFingerprint.method, "incognito")
                assertProfileCall(AdvertisingIdGetterFingerprint.method, "advertising")
                assertProfileCall(AmazonAdvertisingIdFingerprint.method, "advertising")
                assertTrue(AppsFlyerFinalizerFingerprint.method.instructions.any {
                    it.getReference<MethodReference>()?.let { reference ->
                        reference.definingClass == "Lapp/morphe/extension/reddit/patches/banevasion/SdkFingerprint;" &&
                            reference.name == "sanitizeAppsFlyer"
                    } == true
                }, "AppsFlyer final serialization must use the persistent profile")
            }
        }
        val workspace = Files.createTempDirectory("reddit-ban-evasion-test").toFile()
        try {
            val sdkVerifier = SdkDexVerifier(sdk)
            val verifier = object : DexVerifier by sdkVerifier {
                override fun verifyDexDirectory(dexDir: File) {
                    // Patcher 2.9.0's hierarchy check rejects optional classes missing from stock
                    // Reddit too. Run dexdump/D8 on every output file without that unrelated check.
                    val dexFiles = dexDir.walkTopDown().filter { it.isFile && it.extension == "dex" }.toList()
                    assertTrue(dexFiles.isNotEmpty(), "No output DEX files to verify")
                    dexFiles.forEach(sdkVerifier::verifyDexFile)
                }
            }
            Patcher(PatcherConfig(apk, workspace, verifier = verifier, validate = true)).use { patcher ->
                patcher += setOf(checks)
                runBlocking {
                    patcher().collect { result ->
                        result.exception?.let { throw AssertionError("Patch failed: ${result.patch}", it) }
                    }
                }
                // Serialization invokes the SDK verifier and clears cached fingerprint matches.
                patcher.get()
            }
        } finally {
            workspace.deleteRecursively()
        }
    }

    private fun assertProfileField(method: MutableMethod, name: String) {
        assertTrue(method.instructions.any {
            it.getReference<FieldReference>()?.let { field -> field.definingClass == PROFILE && field.name == name } == true
        }, "${method.name} must read profile field $name")
    }

    private fun assertProfileCall(method: MutableMethod, name: String) {
        assertTrue(method.instructions.any {
            it.getReference<MethodReference>()?.let { call -> call.definingClass == PROFILE && call.name == name } == true
        }, "${method.name} must call profile method $name")
    }
}
