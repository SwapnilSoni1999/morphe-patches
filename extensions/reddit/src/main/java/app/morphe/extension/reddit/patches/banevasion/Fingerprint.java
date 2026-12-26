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

    public static final String MANUFACTURER = "Google";
    public static final String BRAND = "google";
    public static final String MODEL, DEVICE, HARDWARE, PRODUCT, BOARD, FINGERPRINT;
    public static final String SOC_MANUFACTURER = "Google";
    public static final String SOC_MODEL;
    public static final String RELEASE = "14";
    public static final int SDK_INT = 34;
    public static final String ID = "AP1A.240505.004";
    public static final String DISPLAY = ID;
    public static final String BOOTLOADER, TYPE = "user", TAGS = "release-keys";
    public static final String CODENAME = "REL", ARCH = "aarch64";
    public static final String CPU_ABI = "arm64-v8a", CPU_ABI2 = "";
    public static final String[] SUPPORTED_ABIS = {CPU_ABI};
    public static final long TIME = 1714435200000L;
    public static final long INSTALL_TIME = PersistentProfile.longValue("install_time");
    public static final int WIDTH_PX, HEIGHT_PX, WIDTH_DP, HEIGHT_DP;
    public static final int PROCESSORS = 8, MAX_HEAP_KB = 524288, MEDIA_PERFORMANCE_CLASS;
    public static final long RAM_KB, RAM_BYTES, DISK_BYTES;
    public static final float DENSITY, XDPI, YDPI, FONT_SCALE;
    public static final int DENSITY_DPI;
    public static final boolean LOW_RAM = false, ACCESSIBILITY;
    public static final String OS_LANGUAGE, KEYBOARD_LANGUAGE, TIMEZONE;

    static {
        // Complete tuples: reporting a random model must not mix hardware from another model.
        final int profile = PersistentProfile.integer("profile");
        if (profile == 0) {
            MODEL = "Pixel 6";
            DEVICE = "oriole";
            HARDWARE = "oriole";
            BOARD = "oriole";
            SOC_MODEL = "Tensor";
            BOOTLOADER = "slider-1.3-11201781";
            WIDTH_PX = 1080;
            HEIGHT_PX = 2400;
            DENSITY_DPI = 420;
            XDPI = 411.0f;
            YDPI = 411.0f;
            RAM_BYTES = 7680L * 1024 * 1024;
            MEDIA_PERFORMANCE_CLASS = 31;
        } else if (profile == 1) {
            MODEL = "Pixel 7";
            DEVICE = "panther";
            HARDWARE = "panther";
            BOARD = "panther";
            SOC_MODEL = "Tensor G2";
            BOOTLOADER = "cloudripper-14.0-11222024";
            WIDTH_PX = 1080;
            HEIGHT_PX = 2400;
            DENSITY_DPI = 440;
            XDPI = 416.0f;
            YDPI = 416.0f;
            RAM_BYTES = 7680L * 1024 * 1024;
            MEDIA_PERFORMANCE_CLASS = 33;
        } else {
            MODEL = "Pixel 7 Pro";
            DEVICE = "cheetah";
            HARDWARE = "cheetah";
            BOARD = "cheetah";
            SOC_MODEL = "Tensor G2";
            BOOTLOADER = "cloudripper-14.0-11222024";
            WIDTH_PX = 1440;
            HEIGHT_PX = 3120;
            DENSITY_DPI = 560;
            XDPI = 512.0f;
            YDPI = 512.0f;
            RAM_BYTES = 11520L * 1024 * 1024;
            MEDIA_PERFORMANCE_CLASS = 33;
        }
        PRODUCT = DEVICE;
        FINGERPRINT = BRAND + "/" + PRODUCT + "/" + DEVICE + ":" + RELEASE + "/" + ID
                + "/11583682:" + TYPE + "/" + TAGS;
        DENSITY = DENSITY_DPI / 160.0f;
        WIDTH_DP = (int) (WIDTH_PX / DENSITY);
        HEIGHT_DP = (int) (HEIGHT_PX / DENSITY);
        RAM_KB = RAM_BYTES / 1024;
        DISK_BYTES = PersistentProfile.longValue("disk_bytes");
        FONT_SCALE = PersistentProfile.floating("font_scale");
        ACCESSIBILITY = PersistentProfile.bool("accessibility");
        final int locale = PersistentProfile.integer("locale");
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
