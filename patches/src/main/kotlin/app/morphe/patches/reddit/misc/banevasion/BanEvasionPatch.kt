package app.morphe.patches.reddit.misc.banevasion

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.getInstruction
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.fieldAccess
import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.Compatibility
import app.morphe.patcher.patch.patch
import app.morphe.patcher.util.registersUsed

/** Opt-in at patch time: an APK without this patch never creates a synthetic profile. */
@Suppress("unused")
val banEvasionPatch = patch(
    name = "Ban evasion",
    description = "SETUP WARNING: For a fresh start, clear Reddit's app data/storage and cache after " +
        "installing the patched APK, before opening Reddit. This signs you out and removes local settings. " +
        "Clearing cache alone does not reset the profile. Reboot your phone only if the app still behaves unexpectedly.\n\n" +
        "ACCOUNT WARNING: Never log in to a banned account again on this device. " +
        "Always create a fresh account for this setup. A fresh account does not guarantee avoiding another ban.\n\n" +
        "Uses persistent synthetic reporting with hardware specs from 50+ GSMArena phone models for Reddit 2026.49.0. " +
        "Uninstalling or clearing app data creates a fresh profile; restarts and updates keep it.",
    default = false
) {
    compatibleWith(
        Compatibility(
            name = "Reddit",
            packageName = "com.reddit.frontpage",
            apkFileType = ApkFileType.APKM,
            appIconColor = 0xFF4500,
            signatures = setOf("970b91143813b4c9d5f3634f672c9fcaa5621b4efaaedafd6c235cbbb869736f"),
            targets = listOf(AppTarget(version = "2026.49.0", minSdk = 29))
        )
    )

    extendWith("extensions/reddit.mpe")

    execute {
        // This precedes content providers, SDK initialization and every reporting hook.
        AttachProfileFingerprint.method.addInstructions(
            0, "invoke-static/range { p1 .. p1 }, $ANDROID_PROFILE->initialize(Landroid/content/Context;)V"
        )

        AndroidIdSupplierFingerprint.let {
            val index = it.instructionMatches.last().index
            val register = it.method.getInstruction(index).registersUsed[0]
            it.method.addInstructions(index + 1, "sget-object v$register, $PROFILE->ANDROID_ID:$STRING")
        }

        // Keep the app's installation initialization; only substitute its returned identifier.
        InstallationIdFingerprint.let {
            it.method.addInstructions(
                it.instructionMatches.first().index + 1,
                """
                    sget-object t0, $PROFILE->INSTALL_ID:$STRING
                    return-object t0
                """
            )
        }

        SessionStateConstructorFingerprint.method.addInstructions(
            0,
            """
                iget-object t0, p1, Lcom/reddit/session/mode/common/SessionId;->sessionMode:Lcom/reddit/session/mode/common/SessionMode;
                sget-object t1, Lcom/reddit/session/mode/common/SessionMode;->INCOGNITO:Lcom/reddit/session/mode/common/SessionMode;
                if-ne t0, t1, :normal_profile
                invoke-static/range { p2 .. p2 }, $PROFILE->incognito($STRING)$STRING
                move-result-object p2
                goto :profile_ready
                :normal_profile
                if-eqz p2, :profile_ready
                sget-object p2, $PROFILE->INSTALL_ID:$STRING
                :profile_ready
                invoke-static/range { p3 .. p3 }, $PROFILE->advertising($STRING)$STRING
                move-result-object p3
                invoke-static/range { p4 .. p4 }, $PROFILE->advertising($STRING)$STRING
                move-result-object p4
            """
        )

        RestoredIncognitoIdFingerprint.let {
            val index = it.instructionMatches.last().index
            val register = it.method.getInstruction(index).registersUsed[0]
            it.method.addInstructions(index, sanitizeRegister(register, "incognito"))
        }
        AdvertisingIdGetterFingerprint.let {
            val index = it.instructionMatches.single().index
            val register = it.method.getInstruction(index).registersUsed[0]
            it.method.addInstructions(index, sanitizeRegister(register, "advertising"))
        }
        AmazonAdvertisingIdFingerprint.let {
            val index = it.instructionMatches.last().index
            val register = it.method.getInstruction(index).registersUsed[0]
            it.method.addInstructions(index + 1, sanitizeRegister(register, "advertising"))
        }

        DeviceNameFingerprint.let {
            listOf("MANUFACTURER", "MODEL").forEachIndexed { i, field ->
                val index = it.instructionMatches[i].index
                val register = it.method.getInstruction(index).registersUsed[0]
                it.method.replaceInstruction(index, "sget-object v$register, $PROFILE->$field:$STRING")
            }
        }
        Fingerprint(
            classFingerprint = UserAgentConfigFingerprint,
            filters = listOf(fieldAccess(definingClass = $$"Landroid/os/Build$VERSION;", name = "RELEASE"))
        ).matchAll(2..2).forEach {
            val index = it.instructionMatches.single().index
            val register = it.method.getInstruction(index).registersUsed[0]
            it.method.replaceInstruction(index, "sget-object v$register, $PROFILE->RELEASE:$STRING")
        }
        for (name in listOf("header", "addHeader")) {
            Fingerprint(
                definingClass = $$"Lokhttp3/Request$Builder;",
                name = name,
                returnType = $$"Lokhttp3/Request$Builder;",
                parameters = listOf(STRING, STRING)
            ).method.addInstructions(
                0,
                """
                    invoke-static/range { p1 .. p2 }, $PROFILE->header($STRING$STRING)$STRING
                    move-result-object p2
                """
            )
        }

        patchTelemetryReporting()
        patchSdkReporting()
    }
}

private fun sanitizeRegister(register: Int, method: String) = """
    invoke-static/range { v$register .. v$register }, $PROFILE->$method($STRING)$STRING
    move-result-object v$register
"""
