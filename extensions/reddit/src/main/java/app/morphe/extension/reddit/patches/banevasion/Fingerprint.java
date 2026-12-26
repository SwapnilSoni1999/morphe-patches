/*
 * Copyright 2026 Morphe.
 * https://github.com/MorpheApp/morphe-patches
 *
 * See the included NOTICE file for GPLv3 Section 7 terms that apply to this code.
 */

package app.morphe.extension.reddit.patches.banevasion;

import android.util.Log;

import androidx.annotation.Nullable;

import java.util.Locale;

import app.morphe.extension.shared.utils.HashUtils;

/** Synthetic reporting data only. Never use these values for Android API feature checks. */
public final class Fingerprint {
    public static final String INSTALL_ID = PersistentProfile.get("install_id");
    public static final String INCOGNITO_ID = PersistentProfile.get("incognito_id");
    public static final String AD_ID = PersistentProfile.get("ad_id");
    public static final String ANDROID_ID = PersistentProfile.get("android_id");
    public static final String GSF_ID = PersistentProfile.get("gsf_id");
    public static final String P_DEVICE_ID = HashUtils.hashHex("SHA-384", ANDROID_ID);

    public static final String MANUFACTURER = PersistentProfile.device("manufacturer");
    public static final String BRAND = PersistentProfile.device("brand");
    public static final String MODEL = PersistentProfile.device("model");
    public static final String DEVICE = PersistentProfile.device("device");
    public static final String HARDWARE = PersistentProfile.device("hardware");
    public static final String PRODUCT = DEVICE, BOARD = DEVICE, FINGERPRINT;
    public static final String SOC_MANUFACTURER = PersistentProfile.device("soc_manufacturer");
    public static final String SOC_MODEL = PersistentProfile.device("soc_model");
    public static final String RELEASE = PersistentProfile.device("release");
    public static final int SDK_INT = Integer.parseInt(PersistentProfile.device("sdk_int"));
    public static final String ID = PersistentProfile.device("build_id"), DISPLAY = ID;
    public static final String BOOTLOADER = PersistentProfile.device("bootloader");
    public static final String TYPE = "user", TAGS = "release-keys";
    public static final String CODENAME = "REL", ARCH = "aarch64";
    public static final String CPU_ABI = "arm64-v8a", CPU_ABI2 = "";
    public static final String[] SUPPORTED_ABIS = {CPU_ABI};
    public static final long TIME = Long.parseLong(PersistentProfile.device("build_time"));
    public static final long INSTALL_TIME = PersistentProfile.longValue("install_time");
    public static final int WIDTH_PX = Integer.parseInt(PersistentProfile.device("width_px"));
    public static final int HEIGHT_PX = Integer.parseInt(PersistentProfile.device("height_px"));
    public static final int DENSITY_DPI = Integer.parseInt(PersistentProfile.device("density_dpi"));
    public static final int PROCESSORS = Integer.parseInt(PersistentProfile.device("processors"));
    public static final int MEDIA_PERFORMANCE_CLASS = Integer.parseInt(PersistentProfile.device("media_performance_class"));
    public static final int MAX_HEAP_KB = 524288, WIDTH_DP, HEIGHT_DP;
    public static final long RAM_BYTES = Long.parseLong(PersistentProfile.device("ram_bytes"));
    public static final long RAM_KB = RAM_BYTES / 1024;
    public static final long DISK_BYTES = PersistentProfile.longValue("disk_bytes");
    public static final float XDPI = Float.parseFloat(PersistentProfile.device("xdpi"));
    public static final float YDPI = Float.parseFloat(PersistentProfile.device("ydpi"));
    public static final float DENSITY, FONT_SCALE;
    public static final boolean LOW_RAM = false, ACCESSIBILITY;
    public static final String OS_LANGUAGE, KEYBOARD_LANGUAGE, TIMEZONE;

    static {
        FINGERPRINT = BRAND + "/" + PRODUCT + "/" + DEVICE + ":" + RELEASE + "/" + ID
                + "/" + PersistentProfile.device("incremental") + ":" + TYPE + "/" + TAGS;
        DENSITY = DENSITY_DPI / 160.0f;
        WIDTH_DP = (int) (WIDTH_PX / DENSITY);
        HEIGHT_DP = (int) (HEIGHT_PX / DENSITY);
        FONT_SCALE = PersistentProfile.floating("font_scale");
        ACCESSIBILITY = PersistentProfile.bool("accessibility");
        int locale = PersistentProfile.integer("locale");
        OS_LANGUAGE = new String[]{"en-US", "en-GB", "en-AU"}[locale];
        KEYBOARD_LANGUAGE = OS_LANGUAGE;
        TIMEZONE = new String[]{"America/New_York", "Europe/London", "Australia/Sydney"}[locale];
    }

    private Fingerprint() {
    }

    /** Separate random aliases per incognito state; idempotent when already sanitized. */
    @Nullable
    public static String incognito(@Nullable String previous) {
        try {
            return PersistentProfile.incognito(previous);
        } catch (RuntimeException ex) {
            Log.e(AndroidProfile.LOG_TAG, "incognito profile failure", ex);
            throw ex;
        }
    }

    /** Keep absent IDs absent: disabled consent must not create a new advertising ID. */
    @Nullable
    public static String advertising(@Nullable String previous) {
        return previous == null || previous.length() == 0 || previous.matches("[0-]+") ? previous : AD_ID;
    }

    /** Defense at the documented OkHttp send boundary, including prefetched/cached values. */
    @Nullable
    public static String header(@Nullable String name, @Nullable String value) {
        try {
            if (name == null || value == null || value.length() == 0) return value;
            String key = name.toLowerCase(Locale.ROOT);
            if (key.equals("device-name")) return MANUFACTURER + ";" + MODEL;
            if (key.equals("x-reddit-dpr")) return Float.toString(DENSITY);
            if (key.equals("x-reddit-width")) return Integer.toString(WIDTH_DP);
            if (key.equals("x-reddit-height")) return Integer.toString(HEIGHT_DP);
            if (key.equals("x-dev-ad-id")) return advertising(value);
            if (key.equals("x-reddit-device-id") || key.equals("client-vendor-id"))
                return PersistentProfile.isIncognito(value) ? value : INSTALL_ID;
            if (key.equals("x-reddit-p-device-id"))
                return PersistentProfile.isIncognito(value) ? value : P_DEVICE_ID;
            if (key.equals("user-agent") && value.startsWith("Reddit/"))
                return value.replaceAll("Android [^ /;()]+", "Android " + RELEASE);
            return value;
        } catch (RuntimeException ex) {
            Log.e(AndroidProfile.LOG_TAG, "header profile failure", ex);
            throw ex;
        }
    }
}
