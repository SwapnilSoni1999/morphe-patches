package app.morphe.patches.reddit.misc.banevasion

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.InstructionLocation.MatchAfterImmediately
import app.morphe.patcher.fieldAccess
import app.morphe.patcher.methodCall
import app.morphe.patcher.opcode
import app.morphe.patcher.string
import com.android.tools.smali.dexlib2.Opcode

internal const val PROFILE = "Lapp/morphe/extension/reddit/patches/banevasion/Fingerprint;"
internal const val ANDROID_PROFILE = "Lapp/morphe/extension/reddit/patches/banevasion/AndroidProfile;"
internal const val STRING = "Ljava/lang/String;"

internal object AttachProfileFingerprint : Fingerprint(
    definingClass = "Lcom/reddit/frontpage/FrontpageApplication;",
    name = "attachBaseContext",
    parameters = listOf("Landroid/content/Context;"),
    returnType = "V"
)

/** The Android ID supplier also contains the SHA-384-derived P-device ID supplier. */
internal object AndroidIdSupplierFingerprint : Fingerprint(
    returnType = "Ljava/lang/Object;",
    parameters = emptyList(),
    filters = listOf(
        string("SHA-384"),
        string("android_id"),
        methodCall(smali = $$"Landroid/provider/Settings$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;"),
        opcode(Opcode.MOVE_RESULT_OBJECT, location = MatchAfterImmediately())
    )
)

internal object InstallationIdFingerprint : Fingerprint(
    returnType = STRING,
    parameters = emptyList(),
    filters = listOf(
        methodCall(opcode = Opcode.INVOKE_VIRTUAL, parameters = emptyList(), returnType = "V"),
        string("com.reddit.frontpage.install_settings.installation_id"),
        string("deviceId has to be initialized before first use")
    )
)

private object SessionStateClassFingerprint : Fingerprint(
    name = "toString",
    returnType = STRING,
    filters = listOf(string("RedditSessionState(id="), string(", googleAdId="), string(", amazonAdId="))
)

internal object SessionStateConstructorFingerprint : Fingerprint(
    classFingerprint = SessionStateClassFingerprint,
    name = "<init>",
    parameters = listOf("Lcom/reddit/session/mode/common/SessionId;", STRING, STRING, STRING, "Lkotlin/jvm/functions/Function0;"),
    returnType = "V"
)

internal object RestoredIncognitoIdFingerprint : Fingerprint(
    returnType = STRING,
    isStatic = true,
    filters = listOf(string("com.reddit.incognito.state"), string("device_id"), opcode(Opcode.RETURN_OBJECT))
)

internal object AdvertisingIdGetterFingerprint : Fingerprint(
    definingClass = $$"Lcom/google/android/gms/ads/identifier/AdvertisingIdClient$Info;",
    name = "getId",
    returnType = STRING,
    parameters = emptyList(),
    filters = listOf(opcode(Opcode.RETURN_OBJECT))
)

internal object AmazonAdvertisingIdFingerprint : Fingerprint(
    returnType = "V",
    filters = listOf(
        string("limit_ad_tracking"),
        string("advertising_id"),
        methodCall(smali = $$"Landroid/provider/Settings$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;"),
        opcode(Opcode.MOVE_RESULT_OBJECT, location = MatchAfterImmediately())
    )
)

internal object DeviceNameFingerprint : Fingerprint(
    name = "<init>",
    filters = listOf(
        fieldAccess(definingClass = "Landroid/os/Build;", name = "MANUFACTURER"),
        fieldAccess(definingClass = "Landroid/os/Build;", name = "MODEL"),
        string("%s;%s")
    )
)

internal object UserAgentConfigFingerprint : Fingerprint(
    name = "<init>",
    filters = listOf(
        string("%s.%d"),
        fieldAccess(definingClass = $$"Landroid/os/Build$VERSION;", name = "RELEASE"),
        fieldAccess(definingClass = $$"Landroid/os/Build$VERSION;", name = "SDK_INT")
    )
)

private object HardwareReportClassFingerprint : Fingerprint(
    name = "toString",
    returnType = STRING,
    filters = listOf(string("HardwareInfo(socManufacturer="), string(", totalMemoryInKb="), string(", supportedAbis="))
)

internal object HardwareReportConstructorFingerprint : Fingerprint(
    classFingerprint = HardwareReportClassFingerprint,
    name = "<init>",
    parameters = listOf(STRING, STRING, STRING, "J", "J", "I", "Ljava/util/List;", "Z", "Z", "Ljava/lang/Integer;"),
    returnType = "V"
)

internal object EventQueueFingerprint : Fingerprint(
    filters = listOf(string("event_cache_db"))
)
