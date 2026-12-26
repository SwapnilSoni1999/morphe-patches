/*
 * Copyright 2026 Morphe.
 * https://github.com/MorpheApp/morphe-patches
 *
 * See the included NOTICE file for GPLv3 Section 7 terms that apply to this code.
 */

package app.morphe.extension.reddit.patches.banevasion;

import android.util.Log;

import androidx.annotation.Nullable;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

/** Synthetic SDK report data. No hardware, settings, stored ID, or sensor is an input. */
public final class SdkFingerprint {
    public static final String AF_UID = PersistentProfile.get("af_uid");
    public static final String CRASH_ID = PersistentProfile.get("crash_id");
    public static final double BATTERY_LEVEL = PersistentProfile.integer("battery_percent") / 100.0;
    public static final long RAM_USED = Fingerprint.RAM_BYTES * PersistentProfile.integer("ram_used_percent") / 100;
    public static final long DISK_USED = Fingerprint.DISK_BYTES * PersistentProfile.integer("disk_used_percent") / 100;
    public static final long BOOT_TIME = PersistentProfile.longValue("boot_time");
    private static final float SENSOR_NOISE = PersistentProfile.floating("sensor_noise");
    private SdkFingerprint() {
    }

    public static Locale locale() {
        return Locale.forLanguageTag(Fingerprint.OS_LANGUAGE.replace('_', '-'));
    }

    public static String language() {
        return locale().toLanguageTag().toLowerCase(Locale.ROOT);
    }

    public static long timezoneMinutes() {
        return TimeZone.getTimeZone(Fingerprint.TIMEZONE).getOffset(System.currentTimeMillis()) / 60000L;
    }

    public static String installDate() {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd_HHmmssZ", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(Fingerprint.INSTALL_TIME));
    }

    @Nullable
    public static String advertisingId(@Nullable String original) {
        return Fingerprint.advertising(original);
    }

    @Nullable
    public static String androidId(@Nullable String original) {
        return original == null || original.isEmpty() ? original : Fingerprint.ANDROID_ID;
    }

    public static Map<String, String> dimensions() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("xdp", String.valueOf(Fingerprint.XDPI));
        map.put("ydp", String.valueOf(Fingerprint.YDPI));
        map.put("x_px", String.valueOf(Fingerprint.WIDTH_PX));
        map.put("y_px", String.valueOf(Fingerprint.HEIGHT_PX));
        map.put("d_dpi", String.valueOf(Fingerprint.DENSITY_DPI));
        map.put("size", "2"); // Android SCREENLAYOUT_SIZE_NORMAL phone profile.
        return map;
    }

    private static Map<String, Object> sensor(int type, String name, float x, float y, float z) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("sT", type);
        map.put("sN", name);
        map.put("sV", "Bosch");
        map.put("sVS", Arrays.asList(x, y, z));
        map.put("sVE", Arrays.asList(x + SENSOR_NOISE, y - SENSOR_NOISE, z));
        return map;
    }

    public static Map<String, Object> sensors() {
        List<Map<String, Object>> sensors = new ArrayList<>();
        sensors.add(sensor(1, "BMI160 Accelerometer", SENSOR_NOISE, -SENSOR_NOISE, 9.80665f));
        sensors.add(sensor(2, "BMM150 Magnetometer", 12.0f + SENSOR_NOISE, 25.0f, -32.0f));
        sensors.add(sensor(4, "BMI160 Gyroscope", SENSOR_NOISE / 10, 0.0f, -SENSOR_NOISE / 10));
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("sensors", sensors);
        return result;
    }

    private static void replace(Map<String, Object> map, String key, Object value) {
        if (map.containsKey(key) && map.get(key) != null) map.put(key, value);
    }

    /** Called immediately before AppsFlyer's finalizer serializes/encrypts its request. */
    @SuppressWarnings("unchecked")
    public static void sanitizeAppsFlyer(@Nullable Map<String, Object> map) {
        try {
            if (map == null) return;
            replace(map, "brand", Fingerprint.BRAND);
            replace(map, "device", Fingerprint.DEVICE);
            replace(map, "product", Fingerprint.PRODUCT);
            replace(map, "sdk", String.valueOf(Fingerprint.SDK_INT));
            replace(map, "model", Fingerprint.MODEL);
            replace(map, "deviceType", Fingerprint.TYPE);
            replace(map, "uid", AF_UID);
            for (String key : new String[]{"advertiserId", "amazon_aid"}) {
                Object adId = map.get(key);
                if (adId instanceof String) map.put(key, advertisingId((String) adId));
            }
            for (String key : new String[]{"gaid", "oaid"}) {
                Object adData = map.get(key);
                if (adData instanceof Map) {
                    Map<String, Object> copy = new LinkedHashMap<>((Map<String, Object>) adData);
                    for (String valueKey : new String[]{"val", "value"}) {
                        Object value = copy.get(valueKey);
                        if (value instanceof String) copy.put(valueKey, advertisingId((String) value));
                    }
                    map.put(key, copy);
                }
            }
            Object android = map.get("android_id");
            if (android instanceof String) map.put("android_id", androidId((String) android));
            replace(map, "lang", locale().getDisplayLanguage(Locale.ENGLISH));
            replace(map, "lang_code", locale().getLanguage());
            replace(map, "country", locale().getCountry());
            replace(map, "network", "WIFI");
            replace(map, "operator", "");
            replace(map, "carrier", "");
            replace(map, "ivc", Boolean.FALSE);
            replace(map, "is_pc", Boolean.FALSE);
            replace(map, "tv", Boolean.FALSE);
            replace(map, "batteryLevel", String.valueOf((float) (BATTERY_LEVEL * 100)));
            replace(map, "last_boot_time", BOOT_TIME);
            replace(map, "installDate", installDate());
            replace(map, "date1", installDate());
            replace(map, "date2", installDate());
            replace(map, "firstLaunchDate", installDate());
            replace(map, "disk", ((Fingerprint.DISK_BYTES - DISK_USED) / 1048576L) + "/"
                    + (Fingerprint.DISK_BYTES / 1048576L));
            if (map.get("cell") instanceof Map) {
                Map<String, Object> cell = new LinkedHashMap<>();
                cell.put("mcc", 0);
                cell.put("mnc", 0);
                map.put("cell", cell);
            }
            if (map.get("deviceData") instanceof Map) {
                Map<String, Object> data = new LinkedHashMap<>((Map<String, Object>) map.get("deviceData"));
                replace(data, "cpu_abi", Fingerprint.CPU_ABI);
                replace(data, "cpu_abi2", Fingerprint.CPU_ABI2);
                replace(data, "arch", Fingerprint.ARCH);
                replace(data, "build_display_id", Fingerprint.DISPLAY);
                replace(data, "dim", dimensions());
                if (data.containsKey("sensors")) data.put("sensors", sensors().get("sensors"));
                replace(data, "btl", String.valueOf((float) (BATTERY_LEVEL * 100)));
                replace(data, "btch", "no");
                map.put("deviceData", data);
            }
        } catch (RuntimeException ex) {
            Log.e(AndroidProfile.LOG_TAG, "sanitizeAppsFlyer failure", ex);
            throw ex;
        }
    }
}
