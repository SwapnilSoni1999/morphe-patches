package app.morphe.patches.reddit.misc.banevasion

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.InstructionLocation.MatchAfterImmediately
import app.morphe.patcher.InstructionLocation.MatchAfterWithin
import app.morphe.patcher.fieldAccess
import app.morphe.patcher.literal
import app.morphe.patcher.methodCall
import app.morphe.patcher.opcode
import app.morphe.patcher.string
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode

internal const val APPS_FLYER_PACKAGE = "Lcom/appsflyer/internal/"
internal const val CRASHLYTICS_COMMON = "Lcom/google/firebase/crashlytics/internal/common/"
internal const val CRASHLYTICS_MODEL = "Lcom/google/firebase/crashlytics/internal/model/"
internal const val RECAPTCHA_PACKAGE = "Lcom/google/android/recaptcha/internal/"

internal object AppsFlyerBuildReportFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    parameters = listOf("Ljava/util/Map;"),
    returnType = "V",
    filters = listOf(string("deviceType"), fieldAccess(smali = "Landroid/os/Build;->TYPE:Ljava/lang/String;"))
)

internal object AppsFlyerDimensionsFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    returnType = "Ljava/util/Map;",
    parameters = listOf("Landroid/content/Context;"),
    filters = listOf(string("xdp"), string("ydp"), string("d_dpi"))
)

internal object AppsFlyerSensorsFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    returnType = "Ljava/util/Map;",
    parameters = emptyList(),
    filters = listOf(string("sensors"), methodCall(smali = "Ljava/util/concurrent/ConcurrentHashMap;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"))
)

internal object AppsFlyerUidFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    returnType = "Ljava/lang/String;",
    parameters = listOf("L"),
    filters = listOf(string("AF_INSTALLATION"), string("-"))
)

internal object AppsFlyerAdCarrierFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    name = "<init>",
    parameters = listOf("Ljava/lang/String;", "Ljava/lang/Boolean;"),
    filters = listOf(
        methodCall(smali = "Ljava/lang/Object;-><init>()V"),
        fieldAccess(type = "Ljava/lang/String;", opcode = Opcode.IPUT_OBJECT),
        fieldAccess(type = "Ljava/lang/Boolean;", opcode = Opcode.IPUT_OBJECT)
    )
)

internal object AppsFlyerAndroidIdFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    filters = listOf(
        string("androidIdCached"),
        methodCall(smali = "Landroid/provider/Settings\$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;"),
        opcode(Opcode.MOVE_RESULT_OBJECT, location = MatchAfterImmediately())
    )
)

internal object AppsFlyerAndroidIdInsertionFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    parameters = listOf("Ljava/util/Map;", "Ljava/lang/String;"),
    filters = listOf(
        string("android_id"),
        methodCall(smali = "Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", location = MatchAfterWithin(3)),
        string("Android ID collection skipped: not available or not permitted")
    )
)

internal object AppsFlyerAdInsertionFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    parameters = listOf("[Ljava/lang/Object;"),
    filters = listOf(
        string("advertiserId"),
        methodCall(parameters = listOf("Ljava/lang/String;", "Ljava/lang/Object;"), returnType = "L", location = MatchAfterWithin(3)),
        string("advertiserIdEnabled")
    )
)

internal object AppsFlyerPropertiesFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    filters = listOf(string("ro.product.cpu.abi"), string("ro.product.cpu.abi2"), string("ro.build.display.id"))
)

internal object AppsFlyerInstallTimeFingerprint : Fingerprint(
    classFingerprint = AppsFlyerBuildReportFingerprint,
    parameters = emptyList(),
    returnType = "Ljava/lang/Long;",
    filters = listOf(fieldAccess(smali = "Landroid/content/pm/PackageInfo;->firstInstallTime:J"))
)

internal object AppsFlyerUpdateTimeFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    filters = listOf(string("date1"), string("date2"), fieldAccess(smali = "Landroid/content/pm/PackageInfo;->lastUpdateTime:J"))
)

internal object AppsFlyerDeepLinkFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    filters = listOf(string("Preparing request "), string("is_first"), string("request_id"), string("referrers"))
)

internal object AppsFlyerUninstallBuildFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    filters = listOf(string("Exception while collecting device brand and model."))
)

internal object AppsFlyerDiagnosticFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    parameters = List(3) { "Ljava/lang/String;" },
    filters = listOf(string("platform_version"), string("advertiserId"), string("android_id"))
)

internal object AppsFlyerAuxiliaryBuildFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    returnType = "Ljava/util/Map;",
    filters = listOf(string("build_number"), string("appsFlyerCount"), fieldAccess(smali = "Landroid/os/Build;->MODEL:Ljava/lang/String;"))
)

internal object AppsFlyerFinalizerFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    parameters = listOf("L", "Ljava/lang/String;", "L"),
    filters = listOf(string("POST"), string("AFFinalizer: reflection init failed."))
)

// The event's counter updater identifies the report map, independently of its field name.
internal object AppsFlyerEventMapFingerprint : Fingerprint(
    definingClass = APPS_FLYER_PACKAGE,
    parameters = listOf("I"),
    returnType = "L",
    filters = listOf(
        fieldAccess(type = "Ljava/util/Map;", opcode = Opcode.IGET_OBJECT),
        string("counter"),
        string("launch_counter")
    )
)

internal fun firebaseDeviceFieldFingerprint(field: String, mask: Int) = Fingerprint(
    accessFlags = listOf(AccessFlags.PUBLIC, AccessFlags.STATIC, AccessFlags.SYNTHETIC),
    parameters = listOf("L"),
    returnType = "V",
    filters = listOf(
        fieldAccess(smali = "Landroid/os/Build;->$field:Ljava/lang/String;"),
        methodCall(smali = "Ljava/lang/Object;->getClass()Ljava/lang/Class;"),
        literal(mask),
        fieldAccess(type = "Ljava/lang/String;", opcode = Opcode.IPUT_OBJECT)
    )
)

internal object FirebaseModelSetterFingerprint : Fingerprint(
    definingClass = "Lcom/google/android/gms/internal/measurement/",
    parameters = emptyList(),
    returnType = "V",
    filters = listOf(
        fieldAccess(smali = "Landroid/os/Build;->MODEL:Ljava/lang/String;"),
        methodCall(smali = "Ljava/util/Objects;->requireNonNull(Ljava/lang/Object;)Ljava/lang/Object;"),
        literal(0x100),
        fieldAccess(type = "Ljava/lang/String;", opcode = Opcode.IPUT_OBJECT)
    )
)

internal object FirebaseModelBuilderFingerprint : Fingerprint(
    parameters = emptyList(),
    returnType = "V",
    filters = listOf(
        fieldAccess(smali = "Landroid/os/Build;->MODEL:Ljava/lang/String;"),
        methodCall(definingClass = "Lcom/google/android/gms/internal/measurement/", parameters = emptyList(), returnType = "V")
    )
)

internal object FirebaseUploadDeviceFingerprint : Fingerprint(
    filters = listOf(string("metadata_fingerprint"), string("Dropping blocked event. appId"), fieldAccess(smali = "Landroid/os/Build;->MODEL:Ljava/lang/String;"))
)

internal object FirebasePreviousOsFingerprint : Fingerprint(
    filters = listOf(string("previous_os_version"), fieldAccess(smali = "Landroid/os/Build\$VERSION;->RELEASE:Ljava/lang/String;"), string("_ou"))
)

internal object FirebaseLocaleFingerprint : Fingerprint(
    parameters = emptyList(),
    returnType = "Z",
    filters = listOf(
        methodCall(smali = "Ljava/util/Calendar;->getInstance()Ljava/util/Calendar;"),
        fieldAccess(opcode = Opcode.IPUT_WIDE, type = "J"),
        methodCall(smali = "Ljava/util/Locale;->getDefault()Ljava/util/Locale;"),
        fieldAccess(opcode = Opcode.IPUT_OBJECT, type = "Ljava/lang/String;")
    )
)

internal object CrashlyticsInstallIdFingerprint : Fingerprint(
    name = "<init>",
    parameters = List(3) { "Ljava/lang/String;" },
    filters = listOf(string("Null crashlyticsInstallId"))
)

internal fun crashlyticsMethodFingerprint(className: String, methodName: String) = Fingerprint(
    definingClass = "$CRASHLYTICS_COMMON$className;",
    name = methodName
)

internal object RecaptchaBuildReportFingerprint : Fingerprint(
    definingClass = RECAPTCHA_PACKAGE,
    name = "invokeSuspend",
    filters = listOf(
        fieldAccess(smali = "Landroid/os/Build;->MANUFACTURER:Ljava/lang/String;"),
        fieldAccess(smali = "Landroid/os/Build;->SUPPORTED_ABIS:[Ljava/lang/String;"),
        fieldAccess(smali = "Landroid/os/Build;->BOOTLOADER:Ljava/lang/String;")
    )
)

internal object RecaptchaBuildTimeFingerprint : Fingerprint(
    definingClass = RECAPTCHA_PACKAGE,
    parameters = emptyList(),
    returnType = "V",
    filters = listOf(fieldAccess(smali = "Landroid/os/Build;->TIME:J"), methodCall(smali = "Ljava/lang/Long;->valueOf(J)Ljava/lang/Long;"))
)

internal object RecaptchaSdkReportFingerprint : Fingerprint(
    definingClass = RECAPTCHA_PACKAGE,
    name = "invokeSuspend",
    filters = listOf(
        fieldAccess(smali = "Landroid/os/Build\$VERSION;->SDK_INT:I"),
        methodCall(smali = "Ljava/lang/String;->valueOf(I)Ljava/lang/String;", location = MatchAfterWithin(8)),
        methodCall(smali = "Ljava/util/Collections;->singletonList(Ljava/lang/Object;)Ljava/util/List;")
    )
)

internal object RecaptchaEnvironmentReportFingerprint : Fingerprint(
    definingClass = RECAPTCHA_PACKAGE,
    name = "invokeSuspend",
    filters = listOf(
        fieldAccess(smali = "Landroid/os/Build\$VERSION;->SDK_INT:I"),
        methodCall(smali = "Landroid/content/Context;->getPackageName()Ljava/lang/String;"),
        string("18.9.4"),
        methodCall(smali = "Ljava/lang/String;->valueOf(I)Ljava/lang/String;")
    )
)

internal object RecaptchaGsfReportFingerprint : Fingerprint(
    definingClass = RECAPTCHA_PACKAGE,
    name = "invokeSuspend",
    filters = listOf(
        string("content://com.google.android.gsf.gservices"),
        string("android_id"),
        methodCall(smali = "Ljava/lang/String;->length()I"),
        fieldAccess(opcode = Opcode.IGET_OBJECT, definingClass = "this"),
        methodCall(smali = "Ljava/util/Collections;->singletonList(Ljava/lang/Object;)Ljava/util/List;")
    )
)
