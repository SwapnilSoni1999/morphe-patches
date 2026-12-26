package app.morphe.patches.reddit.misc.banevasion

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.InstructionLocation.MatchAfterImmediately
import app.morphe.patcher.InstructionLocation.MatchAfterWithin
import app.morphe.patcher.anyInstruction
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.getInstruction
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.fieldAccess
import app.morphe.patcher.methodCall
import app.morphe.patcher.opcode
import app.morphe.patcher.string
import app.morphe.patcher.util.getReference
import app.morphe.patcher.util.matchAllMethodIndicesForEach
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import app.morphe.patcher.util.registersUsed
import app.morphe.patcher.util.smali.ExternalLabel
import app.morphe.util.findInstructionIndicesReversedOrThrow
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference

private const val SDK_DEVICE_PROFILE = "Lapp/morphe/extension/reddit/patches/banevasion/Fingerprint;"
private const val SDK_PROFILE = "Lapp/morphe/extension/reddit/patches/banevasion/SdkFingerprint;"

/** Changes local report attributes; SDK consent, credentials and serializers retain their logic. */
internal fun patchSdkReporting() {
    patchAppsFlyerReporting()
    patchFirebaseReporting()
    patchCrashlyticsReporting()
    patchRecaptchaReporting()
    isolateSdkReportQueues()
}

private fun patchAppsFlyerReporting() {
    AppsFlyerDimensionsFingerprint.method.returnSdkMap("dimensions")
    AppsFlyerSensorsFingerprint.method.returnSdkMap("sensors")
    AppsFlyerUidFingerprint.method.addInstructions(
        0,
        """
            sget-object t0, $SDK_PROFILE->AF_UID:Ljava/lang/String;
            return-object t0
        """
    )

    AppsFlyerAdCarrierFingerprint.method.addInstructions(
        0,
        """
            invoke-static/range { p1 .. p1 }, $SDK_PROFILE->advertisingId(Ljava/lang/String;)Ljava/lang/String;
            move-result-object p1
        """
    )

    AppsFlyerAndroidIdFingerprint.let {
        it.method.replaceResultWithProfile(it.instructionMatches.last().index, "ANDROID_ID", "Ljava/lang/String;")
    }
    listOf(
        AppsFlyerAndroidIdInsertionFingerprint to "androidId",
        AppsFlyerAdInsertionFingerprint to "advertisingId"
    ).forEach { (fingerprint, helper) ->
        val call = fingerprint.instructionMatches[1]
        val valueRegister = call.instruction.registersUsed[2]
        fingerprint.method.sanitizeIdentifier(call.index, valueRegister, helper)
    }

    // Keep the property helper invocation, including its obfuscation-state updates.
    mapOf(
        "ro.product.cpu.abi" to "CPU_ABI",
        "ro.product.cpu.abi2" to "CPU_ABI2",
        "os.arch" to "ARCH",
        "ro.build.display.id" to "DISPLAY"
    ).forEach { (property, profileField) ->
        Fingerprint(
            classFingerprint = AppsFlyerPropertiesFingerprint,
            filters = listOf(
                string(property),
                methodCall(parameters = listOf("Ljava/lang/String;"), returnType = "Ljava/lang/String;", location = MatchAfterWithin(3)),
                opcode(Opcode.MOVE_RESULT_OBJECT, location = MatchAfterImmediately())
            )
        ).let {
            it.method.replaceResultWithProfile(it.instructionMatches.last().index, profileField, "Ljava/lang/String;")
        }
    }

    listOf(
        AppsFlyerInstallTimeFingerprint to "firstInstallTime",
        AppsFlyerUpdateTimeFingerprint to "lastUpdateTime"
    ).forEach { (fingerprint, field) ->
        fingerprint.method.apply {
            findInstructionIndicesReversedOrThrow(fieldAccess(smali = "Landroid/content/pm/PackageInfo;->$field:J"))
                .forEach { replaceResultWithProfile(it, "INSTALL_TIME", "J") }
        }
    }

    AppsFlyerDeepLinkFingerprint.method.apply {
        findInstructionIndicesReversedOrThrow(methodCall(smali = "Ljava/util/Locale;->getDefault()Ljava/util/Locale;"))
            .forEach { replaceInstruction(it, "invoke-static {}, $SDK_PROFILE->locale()Ljava/util/Locale;") }
    }

    // This separate diagnostic path does not pass through the normal event finalizer.
    AppsFlyerDiagnosticFingerprint.method.addInstructions(
        0,
        """
            invoke-static/range { p1 .. p1 }, $SDK_PROFILE->advertisingId(Ljava/lang/String;)Ljava/lang/String;
            move-result-object p1
        """
    )

    val reportMap = AppsFlyerEventMapFingerprint.instructionMatches.first().fieldReference
    AppsFlyerFinalizerFingerprint.method.apply {
        check(parameterTypes.first() == reportMap.definingClass) { "AppsFlyer finalizer event map owner changed" }
        addInstructions(
            0,
            """
                iget-object t0, p1, $reportMap
                invoke-static { t0 }, $SDK_PROFILE->sanitizeAppsFlyer(Ljava/util/Map;)V
            """
        )
    }

    listOf(
        AppsFlyerBuildReportFingerprint to true,
        AppsFlyerDeepLinkFingerprint to false,
        AppsFlyerUninstallBuildFingerprint to false,
        AppsFlyerDiagnosticFingerprint to false,
        AppsFlyerAuxiliaryBuildFingerprint to true
    ).forEach { (fingerprint, includeSdk) -> fingerprint.method.replaceReportedBuild(includeSdk) }
}

private fun patchFirebaseReporting() {
    listOf("BRAND" to 0x400, "MODEL" to 0x800, "MANUFACTURER" to 0x1000, "FINGERPRINT" to 0x2000)
        .forEach { (field, mask) -> firebaseDeviceFieldFingerprint(field, mask).method.replaceReportedBuild() }
    listOf(
        FirebaseModelSetterFingerprint,
        FirebaseModelBuilderFingerprint,
        FirebaseUploadDeviceFingerprint,
        FirebasePreviousOsFingerprint
    ).forEach { it.method.replaceReportedBuild() }

    FirebaseLocaleFingerprint.let {
        val timezoneField = it.instructionMatches[1].fieldReference
        val languageField = it.instructionMatches[3].fieldReference
        it.method.addInstructions(
            0,
            """
                invoke-static {}, $SDK_PROFILE->timezoneMinutes()J
                move-result-wide t0
                iput-wide t0, p0, $timezoneField
                invoke-static {}, $SDK_PROFILE->language()Ljava/lang/String;
                move-result-object t0
                iput-object t0, p0, $languageField
                const/4 t0, 0x0
                return t0
            """
        )
    }
}

private fun patchCrashlyticsReporting() {
    val sessionDevice = crashlyticsMethodFingerprint("CrashlyticsReportDataCapture", "populateSessionDeviceData").method
    val eventDevice = crashlyticsMethodFingerprint("CrashlyticsReportDataCapture", "populateEventDeviceData").method
    val nativeDevice = crashlyticsMethodFingerprint("CrashlyticsController", "createDeviceData").method

    sessionDevice.replaceReportedBuild()
    nativeDevice.replaceReportedBuild()
    sessionDevice.addInstructions(
        0,
        buildCrashlyticsDevice(
            "CrashlyticsReport\$Session\$Device",
            listOf(
                "setArch(I)" to "const/16 t1, 0x9",
                "setModel(Ljava/lang/String;)" to "sget-object t1, $SDK_DEVICE_PROFILE->MODEL:Ljava/lang/String;",
                "setCores(I)" to "sget t1, $SDK_DEVICE_PROFILE->PROCESSORS:I",
                "setRam(J)" to "sget-wide t1, $SDK_DEVICE_PROFILE->RAM_BYTES:J",
                "setDiskSpace(J)" to "sget-wide t1, $SDK_DEVICE_PROFILE->DISK_BYTES:J",
                "setSimulator(Z)" to "const/4 t1, 0x0",
                "setState(I)" to "const/4 t1, 0x0",
                "setManufacturer(Ljava/lang/String;)" to "sget-object t1, $SDK_DEVICE_PROFILE->MANUFACTURER:Ljava/lang/String;",
                "setModelClass(Ljava/lang/String;)" to "sget-object t1, $SDK_DEVICE_PROFILE->PRODUCT:Ljava/lang/String;"
            )
        )
    )
    eventDevice.addInstructions(
        0,
        buildCrashlyticsDevice(
            "CrashlyticsReport\$Session\$Event\$Device",
            listOf(
                "setBatteryLevel(Ljava/lang/Double;)" to """
                    sget-wide t1, $SDK_PROFILE->BATTERY_LEVEL:D
                    invoke-static { t1, t2 }, Ljava/lang/Double;->valueOf(D)Ljava/lang/Double;
                    move-result-object t1
                """,
                "setBatteryVelocity(I)" to "const/4 t1, 0x1",
                "setProximityOn(Z)" to "const/4 t1, 0x0",
                "setOrientation(I)" to "const/4 t1, 0x1",
                "setRamUsed(J)" to "sget-wide t1, $SDK_PROFILE->RAM_USED:J",
                "setDiskUsed(J)" to "sget-wide t1, $SDK_PROFILE->DISK_USED:J"
            )
        )
    )
    val nativeType = "${CRASHLYTICS_MODEL}StaticSessionData\$DeviceData;"
    nativeDevice.addInstructions(
        0,
        """
            const/16 t0, 0x9
            sget-object t1, $SDK_DEVICE_PROFILE->MODEL:Ljava/lang/String;
            sget t2, $SDK_DEVICE_PROFILE->PROCESSORS:I
            sget-wide t3, $SDK_DEVICE_PROFILE->RAM_BYTES:J
            sget-wide t5, $SDK_DEVICE_PROFILE->DISK_BYTES:J
            const/4 t7, 0x0
            const/4 t8, 0x0
            sget-object t9, $SDK_DEVICE_PROFILE->MANUFACTURER:Ljava/lang/String;
            sget-object t10, $SDK_DEVICE_PROFILE->PRODUCT:Ljava/lang/String;
            invoke-static/range { t0 .. t10 }, $nativeType->create(ILjava/lang/String;IJJZILjava/lang/String;Ljava/lang/String;)$nativeType
            move-result-object t0
            return-object t0
        """
    )

    listOf(
        "CrashlyticsReportDataCapture" to "getDeviceArchitecture",
        "CrashlyticsReportDataCapture" to "populateSessionOperatingSystemData",
        "CrashlyticsController" to "createOsData",
        "IdManager" to "getModelName",
        "IdManager" to "getOsBuildVersionString",
        "IdManager" to "getOsDisplayVersionString"
    ).forEach { (className, methodName) ->
        val method = crashlyticsMethodFingerprint(className, methodName).method
        method.replaceReportedBuild()
        if (methodName == "populateSessionOperatingSystemData" || methodName == "createOsData") {
            method.findInstructionIndicesReversedOrThrow(methodCall(smali = "${CRASHLYTICS_COMMON}CommonUtils;->isRooted()Z"))
                .forEach { index ->
                    val resultIndex = index + 1
                    val register = method.getInstruction<OneRegisterInstruction>(resultIndex).registerA
                    method.replaceInstruction(resultIndex, "const/4 v$register, 0x0")
                }
        }
    }

    Fingerprint(
        definingClass = "${CRASHLYTICS_COMMON}CrashlyticsReportDataCapture;",
        filters = listOf(fieldAccess(smali = "Landroid/content/res/Configuration;->orientation:I"))
    ).matchAllMethodIndicesForEach { index ->
        val register = getInstruction<OneRegisterInstruction>(index).registerA
        replaceInstruction(index, "const/4 v$register, 0x1")
    }
    CrashlyticsInstallIdFingerprint.method.addInstructions(
        0,
        "sget-object p1, $SDK_PROFILE->CRASH_ID:Ljava/lang/String;"
    )
}

private fun patchRecaptchaReporting() {
    // Only the plain local report collectors are matched. Challenge and token paths are untouched.
    listOf(
        RecaptchaBuildReportFingerprint,
        RecaptchaBuildTimeFingerprint,
        RecaptchaSdkReportFingerprint,
        RecaptchaEnvironmentReportFingerprint
    ).forEach { it.method.replaceReportedBuild(includeSdk = true) }

    RecaptchaGsfReportFingerprint.let {
        val reportValue = it.instructionMatches[2].instruction.registersUsed.first()
        val serializeStart = it.method.getInstruction(it.instructionMatches[3].index)
        // Reuse the existing protobuf serializer after supplying the profile's decimal GSF ID.
        it.method.addInstructions(
            0,
            """
                sget-object v$reportValue, $SDK_DEVICE_PROFILE->GSF_ID:Ljava/lang/String;
                goto :serialize_gsf_report
            """,
            ExternalLabel("serialize_gsf_report", serializeStart)
        )
    }
}

private fun isolateSdkReportQueues() {
    // Keep previous files intact, but prevent already serialized identifiers from being uploaded.
    mapOf(
        "AFRequestCache" to "AFRequestCachePersistentV2",
        ".com.google.firebase.crashlytics.files.v1" to ".com.google.firebase.crashlytics.persistent-v2.files.v1",
        ".com.google.firebase.crashlytics.files.v2" to ".com.google.firebase.crashlytics.persistent-v2.files.v2",
        ".crashlytics.v3" to ".crashlytics.persistent-v2.v3",
        "com.google.android.datatransport.events" to "com.google.android.datatransport.persistent-v2.events",
        "google_app_measurement.db" to "google_app_measurement_persistent_v2.db",
        "google_app_measurement_local.db" to "google_app_measurement_persistent_local_v2.db"
    ).forEach { (original, replacement) ->
        Fingerprint(filters = listOf(string(original))).matchAllMethodIndicesForEach { index ->
            val register = getInstruction<OneRegisterInstruction>(index).registerA
            replaceInstruction(index, "const-string v$register, \"$replacement\"")
        }
    }
}

private fun MutableMethod.returnSdkMap(helper: String) = addInstructions(
    0,
    """
        invoke-static {}, $SDK_PROFILE->$helper()Ljava/util/Map;
        move-result-object t0
        return-object t0
    """
)

private fun MutableMethod.sanitizeIdentifier(index: Int, register: Int, helper: String) = addInstructions(
    index,
    """
        invoke-static/range { v$register .. v$register }, $SDK_PROFILE->$helper(Ljava/lang/String;)Ljava/lang/String;
        move-result-object v$register
    """
)

private fun MutableMethod.replaceResultWithProfile(index: Int, field: String, type: String) {
    val register = getInstruction<OneRegisterInstruction>(index).registerA
    val instruction = when {
        type == "J" || type == "D" -> "sget-wide"
        type.startsWith("L") || type.startsWith("[") -> "sget-object"
        else -> "sget"
    }
    replaceInstruction(index, "$instruction v$register, $SDK_DEVICE_PROFILE->$field:$type")
}

private fun MutableMethod.replaceReportedBuild(includeSdk: Boolean = false) {
    findInstructionIndicesReversedOrThrow(
        anyInstruction(
            fieldAccess(definingClass = "Landroid/os/Build;"),
            fieldAccess(definingClass = "Landroid/os/Build\$VERSION;")
        )
    ).forEach { index ->
        val field = getInstruction(index).getReference<FieldReference>()!!
        // Real SDK level checks still select Android APIs outside these explicit report collectors.
        if (field.name != "SDK_INT" || includeSdk) {
            replaceResultWithProfile(index, if (field.name == "INCREMENTAL") "ID" else field.name, field.type)
        }
    }
}

private fun buildCrashlyticsDevice(model: String, setters: List<Pair<String, String>>): String {
    val type = "$CRASHLYTICS_MODEL$model;"
    val builder = "$CRASHLYTICS_MODEL$model\$Builder;"
    return buildString {
        appendLine("invoke-static {}, $type->builder()$builder")
        appendLine("move-result-object t0")
        setters.forEach { (setter, value) ->
            appendLine(value.trimIndent())
            val registers = if (setter.endsWith("(J)")) "t0, t1, t2" else "t0, t1"
            appendLine("invoke-virtual { $registers }, $builder->$setter$builder")
            appendLine("move-result-object t0")
        }
        appendLine("invoke-virtual { t0 }, $builder->build()$type")
        appendLine("move-result-object t0")
        appendLine("return-object t0")
    }
}
