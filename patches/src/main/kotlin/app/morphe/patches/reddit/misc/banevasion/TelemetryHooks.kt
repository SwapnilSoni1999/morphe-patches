package app.morphe.patches.reddit.misc.banevasion

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.getInstruction
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.fieldAccess
import app.morphe.patcher.util.registersUsed
import com.android.tools.smali.dexlib2.Opcode

private const val CLIENT = "Lcom/reddit/data/common/client/"

/**
 * Protobuf field names are semantic schema names; setter names are obfuscated and deliberately
 * not matched. Hooking setters preserves the callers' optional/null and incognito gates.
 */
private fun reportSetter(message: String, field: String, type: String, opcode: Opcode) = Fingerprint(
    definingClass = "$CLIENT$message;",
    isStatic = true,
    parameters = listOf("$CLIENT$message;", type),
    returnType = "V",
    filters = listOf(fieldAccess(opcode = opcode, definingClass = "$CLIENT$message;", name = field, type = type))
)

internal fun patchTelemetryReporting() {
    // This data class is only the hardware upload report, never Android's actual device state.
    HardwareReportConstructorFingerprint.method.addInstructions(
        0,
        """
            sget-object p1, $PROFILE->SOC_MANUFACTURER:$STRING
            sget-object p2, $PROFILE->SOC_MODEL:$STRING
            sget-object p3, $PROFILE->HARDWARE:$STRING
            sget-wide p4, $PROFILE->RAM_KB:J
            sget p6, $PROFILE->MAX_HEAP_KB:I
            int-to-long p6, p6
            sget p8, $PROFILE->PROCESSORS:I
            sget-object p9, $PROFILE->CPU_ABI:$STRING
            invoke-static/range { p9 .. p9 }, Ljava/util/Collections;->singletonList(Ljava/lang/Object;)Ljava/util/List;
            move-result-object p9
            const/16 p10, 0x1
            sget-boolean p11, $PROFILE->LOW_RAM:Z
            sget p12, $PROFILE->MEDIA_PERFORMANCE_CLASS:I
            invoke-static/range { p12 .. p12 }, Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;
            move-result-object p12
        """
    )

    for ((field, profileField) in mapOf(
        "osVersion_" to "RELEASE",
        "deviceName_" to "MODEL",
        "deviceManufacturer_" to "MANUFACTURER",
        "primaryLanguage_" to "OS_LANGUAGE",
        "languageList_" to "OS_LANGUAGE",
        "keyboardLanguageList_" to "KEYBOARD_LANGUAGE"
    )) {
        reportSetter("platform/Platform", field, STRING, Opcode.IPUT_OBJECT).method.addInstructions(
            0, "sget-object p1, $PROFILE->$profileField:$STRING"
        )
    }
    reportSetter("platform/AssistiveTechnology", "screenReaderOn_", "Z", Opcode.IPUT_BOOLEAN)
        .method.addInstructions(0, "sget-boolean p1, $PROFILE->ACCESSIBILITY:Z")
    reportSetter("app/App", "installTimestamp_", "J", Opcode.IPUT_WIDE)
        .method.addInstructions(0, "sget-wide p1, $PROFILE->INSTALL_TIME:J")

    for ((field, profileField) in mapOf("width_" to "WIDTH_PX", "height_" to "HEIGHT_PX")) {
        reportSetter("screen/Screen", field, "I", Opcode.IPUT).method.addInstructions(
            0, "sget p1, $PROFILE->$profileField:I"
        )
    }
    reportSetter("screen/Screen", "sizeClass_", STRING, Opcode.IPUT_OBJECT)
        .method.addInstructions(0, "const-string p1, \"compact\"")
    for (field in listOf("osFontSize_", "appFontSize_")) {
        reportSetter("screen/TextSettings", field, STRING, Opcode.IPUT_OBJECT).method.addInstructions(
            0,
            """
                sget t0, $PROFILE->FONT_SCALE:F
                invoke-static/range { t0 .. t0 }, Ljava/lang/Float;->toString(F)$STRING
                move-result-object p1
            """
        )
    }
    for (field in listOf("googleAaid_", "amazonAid_")) {
        reportSetter("request/Request", field, STRING, Opcode.IPUT_OBJECT).method.addInstructions(
            0,
            """
                invoke-static/range { p1 .. p1 }, $PROFILE->advertising($STRING)$STRING
                move-result-object p1
            """
        )
    }

    // Previously serialized reports must not reintroduce pre-patch device values.
    EventQueueFingerprint.let {
        val index = it.instructionMatches.single().index
        val register = it.method.getInstruction(index).registersUsed[0]
        it.method.replaceInstruction(index, "const-string v$register, \"event_cache_persistent_v2\"")
    }
}
