/*
 * Copyright 2026 Morphe.
 * https://github.com/MorpheApp/morphe-patches
 *
 * See the included NOTICE file for GPLv3 Section 7 terms that apply to this code.
 */

package app.morphe.extension.reddit.patches.banevasion;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Checks the outgoing reporting contract using deliberate original-value sentinels. */
public class ReportingProfileTest {
    private static final String ZERO_UUID = "00000000-0000-0000-0000-000000000000";

    @ClassRule
    public static final TemporaryFolder storage = new TemporaryFolder();

    @BeforeClass
    public static void initialize() {
        PersistentProfile.initialize(storage.getRoot());
    }

    @Test
    public void syntheticIdentifiersHaveConsistentFormats() throws Exception {
        assertEquals(4, UUID.fromString(Fingerprint.INSTALL_ID).version());
        assertEquals(4, UUID.fromString(Fingerprint.AD_ID).version());
        assertTrue(Fingerprint.ANDROID_ID.matches("[a-f0-9]{16}"));
        assertTrue(Fingerprint.P_DEVICE_ID.matches("[a-f0-9]{96}"));
        byte[] hash = MessageDigest.getInstance("SHA-384")
                .digest(Fingerprint.ANDROID_ID.getBytes(StandardCharsets.UTF_8));
        StringBuilder expected = new StringBuilder();
        for (byte value : hash) expected.append(String.format("%02x", value & 255));
        assertEquals(expected.toString(), Fingerprint.P_DEVICE_ID);
        assertTrue(Long.parseLong(Fingerprint.GSF_ID) > 0);
        assertTrue(Fingerprint.INSTALL_TIME < System.currentTimeMillis());
        assertTrue(SdkFingerprint.AF_UID.startsWith(Fingerprint.INSTALL_TIME + "-"));
        assertTrue(SdkFingerprint.CRASH_ID.matches("[0-9a-f]{32}"));
    }

    @Test
    public void buildDisplayAndResourceValuesAgree() {
        assertEquals(Fingerprint.RAM_BYTES, Fingerprint.RAM_KB * 1024);
        assertEquals(Fingerprint.WIDTH_DP, (int) (Fingerprint.WIDTH_PX / Fingerprint.DENSITY));
        assertEquals(Fingerprint.HEIGHT_DP, (int) (Fingerprint.HEIGHT_PX / Fingerprint.DENSITY));
        assertEquals(Fingerprint.PRODUCT, Fingerprint.DEVICE);
        assertEquals(Fingerprint.BOARD, Fingerprint.DEVICE);
        assertEquals(Fingerprint.HARDWARE, Fingerprint.DEVICE);
        assertTrue(Fingerprint.FINGERPRINT.contains(
                "/" + Fingerprint.DEVICE + ":" + Fingerprint.RELEASE + "/"));
        assertEquals(Fingerprint.OS_LANGUAGE, Fingerprint.KEYBOARD_LANGUAGE);
        assertEquals(Fingerprint.OS_LANGUAGE, SdkFingerprint.locale().toLanguageTag());
        assertEquals(String.valueOf(Fingerprint.WIDTH_PX), SdkFingerprint.dimensions().get("x_px"));
        assertEquals(String.valueOf(Fingerprint.HEIGHT_PX), SdkFingerprint.dimensions().get("y_px"));
        assertEquals(String.valueOf(Fingerprint.DENSITY_DPI), SdkFingerprint.dimensions().get("d_dpi"));
        assertTrue(SdkFingerprint.RAM_USED > 0 && SdkFingerprint.RAM_USED < Fingerprint.RAM_BYTES);
        assertTrue(SdkFingerprint.DISK_USED > 0 && SdkFingerprint.DISK_USED < Fingerprint.DISK_BYTES);
        assertTrue(SdkFingerprint.BATTERY_LEVEL >= 0 && SdkFingerprint.BATTERY_LEVEL <= 1);
    }

    @Test
    public void initializationIsIdempotentButCannotSwitchProfiles() {
        PersistentProfile.initialize(new File(storage.getRoot(), "."));
        assertThrows(IllegalStateException.class,
                () -> PersistentProfile.initialize(new File(storage.getRoot(), "other-install")));
    }

    @Test
    public void incognitoAliasesAreSeparateStableAndIdempotent() {
        String original = "original-saved-incognito-state";
        String alias = Fingerprint.incognito(original);
        assertNotEquals(original, alias);
        assertNotEquals(Fingerprint.INSTALL_ID, alias);
        assertEquals(alias, Fingerprint.incognito(original));
        assertEquals(alias, Fingerprint.incognito(alias));
        assertNotEquals(alias, Fingerprint.incognito("reset-incognito-state"));
        assertEquals(alias, Fingerprint.header("X-Reddit-Device-ID", alias));
        assertEquals(alias, Fingerprint.header("X-Reddit-P-Device-ID", alias));
        assertEquals(alias, Fingerprint.header("Client-Vendor-ID", alias));
        assertTrue(PersistentProfile.isIncognito(alias));
        assertFalse(PersistentProfile.isIncognito(Fingerprint.INSTALL_ID));
        assertNull(Fingerprint.incognito(null));
        assertEquals("", Fingerprint.incognito(""));
    }

    @Test
    public void concurrentIncognitoCallsShareOneAlias() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Callable<String>> tasks = new ArrayList<>();
            for (int i = 0; i < 100; i++) {
                tasks.add(() -> Fingerprint.incognito("concurrent-incognito-state"));
            }
            Set<String> aliases = new HashSet<>();
            for (var future : pool.invokeAll(tasks)) aliases.add(future.get());
            assertEquals(1, aliases.size());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    public void consentSentinelsRemainAbsentAcrossReportingBoundaries() {
        for (String absent : new String[]{null, "", "0", "0000000000000000", ZERO_UUID}) {
            assertSame(absent, Fingerprint.advertising(absent));
            assertSame(absent, SdkFingerprint.advertisingId(absent));
            assertSame(absent, Fingerprint.header("X-Dev-Ad-Id", absent));
        }
        assertNull(SdkFingerprint.androidId(null));
        assertEquals("", SdkFingerprint.androidId(""));
        assertEquals(Fingerprint.AD_ID, Fingerprint.advertising("original-ad-id"));
        assertEquals(Fingerprint.AD_ID, SdkFingerprint.advertisingId("original-ad-id"));
        assertEquals(Fingerprint.ANDROID_ID, SdkFingerprint.androidId("original-android-id"));
    }

    @Test
    public void requestHeadersUseTheProfileWithoutChangingProtocolFields() {
        assertEquals(Fingerprint.INSTALL_ID, Fingerprint.header("Client-Vendor-ID", "cached-original-id"));
        assertEquals(Fingerprint.P_DEVICE_ID, Fingerprint.header("X-Reddit-P-Device-ID", "cached-original-id"));
        assertEquals(Integer.toString(Fingerprint.WIDTH_DP), Fingerprint.header("x-reddit-width", "9999"));
        assertEquals(Integer.toString(Fingerprint.HEIGHT_DP), Fingerprint.header("x-reddit-height", "9999"));
        assertEquals(Float.toString(Fingerprint.DENSITY), Fingerprint.header("x-reddit-dpr", "9.9"));
        assertEquals(Fingerprint.MANUFACTURER + ";" + Fingerprint.MODEL,
                Fingerprint.header("Device-Name", "Original;Hardware"));
        assertEquals("Reddit/Version 2026.49.0/Build 2649041/Android " + Fingerprint.RELEASE,
                Fingerprint.header("User-Agent", "Reddit/Version 2026.49.0/Build 2649041/Android 99"));
        for (String header : new String[]{"Authorization", "x-reddit-loid", "x-reddit-session",
                "X-Attestation-Device-Token", "X-Attestation-Token", "X-Signature", "RequestTimestamp",
                "Content-Type", "X-Unrelated"}) {
            assertEquals(header, "unchanged-value", Fingerprint.header(header, "unchanged-value"));
        }
        assertEquals("OtherClient/Android 99", Fingerprint.header("User-Agent", "OtherClient/Android 99"));
        assertEquals("value", Fingerprint.header(null, "value"));
        assertNull(Fingerprint.header("Device-Name", null));
        assertEquals("", Fingerprint.header("Device-Name", ""));
    }

    @Test
    public void sdkPayloadUsesOneCoherentProfileAndPreservesOtherFields() {
        Map<String, Object> payload = new LinkedHashMap<>();
        for (String key : Arrays.asList("brand", "device", "product", "model", "deviceType", "uid", "sdk",
                "lang", "lang_code", "country", "network", "operator", "carrier", "ivc", "last_boot_time",
                "disk", "installDate", "date1", "date2", "firstLaunchDate", "batteryLevel", "is_pc", "tv")) {
            payload.put(key, "ORIGINAL_" + key);
        }
        payload.put("advertiserId", "original-ad-id");
        payload.put("android_id", "original-android-id");
        payload.put("amazon_aid", "ORIGINAL_amazon");
        Map<String, Object> oaid = new LinkedHashMap<>();
        oaid.put("val", "ORIGINAL_oaid");
        oaid.put("isManual", Boolean.FALSE);
        payload.put("oaid", oaid);
        payload.put("authorization", "unchanged-value");
        payload.put("advertiserIdEnabled", "false");
        Map<String, Object> device = new LinkedHashMap<>();
        for (String key : Arrays.asList("cpu_abi", "cpu_abi2", "arch", "build_display_id", "dim", "sensors", "btl", "btch")) {
            device.put(key, "ORIGINAL_" + key);
        }
        payload.put("deviceData", device);
        payload.put("cell", Map.of("mcc", "ORIGINAL_mcc"));
        SdkFingerprint.sanitizeAppsFlyer(payload);

        assertFalse(payload.toString().contains("ORIGINAL_"));
        assertEquals(Fingerprint.MODEL, payload.get("model"));
        assertEquals(Fingerprint.AD_ID, payload.get("advertiserId"));
        assertEquals(Fingerprint.AD_ID, payload.get("amazon_aid"));
        assertEquals(Fingerprint.AD_ID, ((Map<?, ?>) payload.get("oaid")).get("val"));
        assertEquals(Boolean.FALSE, ((Map<?, ?>) payload.get("oaid")).get("isManual"));
        assertEquals(Fingerprint.ANDROID_ID, payload.get("android_id"));
        assertEquals(SdkFingerprint.AF_UID, payload.get("uid"));
        for (String key : new String[]{"installDate", "date1", "date2", "firstLaunchDate"}) {
            assertEquals(SdkFingerprint.installDate(), payload.get(key));
        }
        assertEquals("unchanged-value", payload.get("authorization"));
        assertEquals("false", payload.get("advertiserIdEnabled"));
        assertEquals("ORIGINAL_oaid", oaid.get("val"));
        assertEquals("ORIGINAL_cpu_abi", device.get("cpu_abi"));
        Map<String, Object> once = new LinkedHashMap<>(payload);
        SdkFingerprint.sanitizeAppsFlyer(payload);
        assertEquals(once, payload);
    }

    @Test
    public void sdkPayloadDoesNotInventAbsentTrackingFields() {
        SdkFingerprint.sanitizeAppsFlyer(null);
        Map<String, Object> empty = new LinkedHashMap<>();
        SdkFingerprint.sanitizeAppsFlyer(empty);
        assertTrue(empty.isEmpty());

        for (String absent : new String[]{null, "", "0", ZERO_UUID}) {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("advertiserId", absent);
            payload.put("amazon_aid", absent);
            payload.put("model", null);
            Map<String, Object> gaid = new LinkedHashMap<>();
            gaid.put("val", absent);
            gaid.put("value", absent);
            gaid.put("isManual", Boolean.FALSE);
            payload.put("gaid", gaid);
            Map<String, Object> before = new LinkedHashMap<>(payload);
            SdkFingerprint.sanitizeAppsFlyer(payload);
            assertEquals(before, payload);
        }
    }

    @Test
    public void sensorReportsHaveStableThreeDimensionalVectors() {
        Map<String, Object> report = SdkFingerprint.sensors();
        assertEquals(report, SdkFingerprint.sensors());
        List<?> sensors = (List<?>) report.get("sensors");
        assertEquals(3, sensors.size());
        for (Object item : sensors) {
            Map<?, ?> sensor = (Map<?, ?>) item;
            assertEquals(3, ((List<?>) sensor.get("sVS")).size());
            assertEquals(3, ((List<?>) sensor.get("sVE")).size());
        }
    }
}
