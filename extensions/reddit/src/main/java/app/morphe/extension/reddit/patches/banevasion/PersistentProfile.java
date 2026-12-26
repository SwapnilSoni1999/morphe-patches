/*
 * Copyright 2026 Morphe.
 * https://github.com/MorpheApp/morphe-patches
 *
 * See the included NOTICE file for GPLv3 Section 7 terms that apply to this code.
 */

package app.morphe.extension.reddit.patches.banevasion;

import androidx.annotation.Nullable;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.Properties;
import java.util.UUID;

import app.morphe.extension.shared.utils.HashUtils;

/** One durable synthetic profile, shared by all processes of this app installation. */
public final class PersistentProfile {
    @Nullable
    private static File directory;
    @Nullable
    private static Properties values;
    private static Properties deviceValues;

    private PersistentProfile() {
    }

    /** Called before any reporting helper initializes. Never uses device attributes as input. */
    public static synchronized void initialize(File location) {
        try {
            File canonical = location.getCanonicalFile();
            if (directory != null) {
                if (!directory.equals(canonical)) throw new IllegalStateException("Profile storage already initialized");
                return;
            }
            Files.createDirectories(canonical.toPath());
            try (RandomAccessFile lockFile = new RandomAccessFile(new File(canonical, "profile.lock"), "rw");
                 FileLock lock = lockFile.getChannel().lock()) {
                File target = new File(canonical, "profile.properties");
                Properties loaded;
                if (target.exists()) {
                    loaded = read(target);
                } else {
                    loaded = generate();
                    write(canonical, loaded);
                }
                validate(loaded);
                // Publish only after durable creation/validation has succeeded.
                deviceValues = DeviceCatalog.read(loaded);
                values = loaded;
                directory = canonical;
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot load or persist synthetic profile", e);
        }
    }

    public static synchronized String get(String key) {
        requireInitialized();
        String value = values.getProperty(key);
        if (value == null) throw new IllegalStateException("Missing synthetic profile value: " + key);
        return value;
    }

    public static synchronized String device(String key) {
        requireInitialized();
        String value = deviceValues.getProperty(key);
        if (value == null) throw new IllegalStateException("Missing device profile field: " + key);
        return value;
    }

    public static int integer(String key) { return Integer.parseInt(get(key)); }
    public static long longValue(String key) { return Long.parseLong(get(key)); }
    public static float floating(String key) { return Float.parseFloat(get(key)); }
    public static boolean bool(String key) { return Boolean.parseBoolean(get(key)); }

    private static void requireInitialized() {
        if (values == null) throw new IllegalStateException("Synthetic profile must be initialized before reporting");
    }

    /** Survives restarts; different incognito reset states still receive distinct aliases. */
    @Nullable
    public static synchronized String incognito(@Nullable String previous) {
        if (previous == null || previous.isEmpty()) return previous;
        requireInitialized();
        String key = "incognito.alias." + HashUtils.hashHex(HashUtils.SHA_256, previous);
        String known = values.getProperty(key);
        if (values.containsKey("incognito.known." + previous)) return previous;
        if (known != null) return known;
        try (RandomAccessFile lockFile = new RandomAccessFile(new File(directory, "profile.lock"), "rw");
             FileLock lock = lockFile.getChannel().lock()) {
            Properties latest = read(new File(directory, "profile.properties"));
            checkSameProfile(latest);
            if (latest.containsKey("incognito.known." + previous)) {
                values = latest;
                return previous;
            }
            String alias = latest.getProperty(key);
            if (alias == null) {
                alias = UUID.randomUUID().toString();
                latest.setProperty(key, alias);
                latest.setProperty("incognito.known." + alias, "true");
                write(directory, latest);
            }
            values = latest;
            return alias;
        } catch (IOException e) {
            throw new IllegalStateException("Cannot persist incognito alias", e);
        }
    }

    /** Recognizes aliases created by another app process or restored from a saved session. */
    public static synchronized boolean isIncognito(@Nullable String value) {
        if (value == null || value.length() != 36) return false;
        requireInitialized();
        if (value.equals(values.getProperty("install_id"))) return false;
        String key = "incognito.known." + value;
        if (values.containsKey(key)) return true;
        try (RandomAccessFile lockFile = new RandomAccessFile(new File(directory, "profile.lock"), "rw");
             FileLock lock = lockFile.getChannel().lock()) {
            Properties latest = read(new File(directory, "profile.properties"));
            checkSameProfile(latest);
            values = latest;
            return latest.containsKey(key);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read incognito alias", e);
        }
    }

    private static void checkSameProfile(Properties latest) throws IOException {
        for (String key : values.stringPropertyNames()) {
            if (!key.startsWith("incognito.") && !values.getProperty(key).equals(latest.getProperty(key)))
                throw new IOException("Synthetic profile changed while running: " + key);
        }
    }

    private static Properties generate() {
        SecureRandom random = new SecureRandom();
        Properties p = new Properties();
        p.setProperty("version", "2");
        p.setProperty("install_id", UUID.randomUUID().toString());
        p.setProperty("incognito_id", UUID.randomUUID().toString());
        p.setProperty("ad_id", UUID.randomUUID().toString());
        byte[] android = new byte[8];
        random.nextBytes(android);
        p.setProperty("android_id", HashUtils.toHex(android));
        p.setProperty("gsf_id", Long.toString(1L + (random.nextLong() & 0x3fffffffffffffffL)));
        DeviceCatalog.populate(p, random);
        p.setProperty("locale", Integer.toString(random.nextInt(3)));
        p.setProperty("font_scale", new String[]{"1.0", "1.15", "1.3"}[random.nextInt(3)]);
        p.setProperty("accessibility", Boolean.toString(random.nextInt(8) == 0));
        final long now = System.currentTimeMillis();
        final long install = now - 1 - ((random.nextLong() & Long.MAX_VALUE) % Math.max(1L,
                Math.min(66L * 86400000L, now - Long.parseLong(p.getProperty("device.build_time")))));
        p.setProperty("install_time", Long.toString(install));
        p.setProperty("af_uid", install + "-" + (random.nextLong() & Long.MAX_VALUE));
        p.setProperty("crash_id", UUID.randomUUID().toString().replace("-", ""));
        p.setProperty("battery_percent", Integer.toString(30 + random.nextInt(65)));
        p.setProperty("ram_used_percent", Integer.toString(25 + random.nextInt(35)));
        p.setProperty("disk_used_percent", Integer.toString(15 + random.nextInt(60)));
        p.setProperty("boot_time", Long.toString(now - (3600000L + random.nextInt(604800000))));
        p.setProperty("sensor_noise", Float.toString(random.nextFloat() * 0.1f));
        return p;
    }

    private static Properties read(File file) throws IOException {
        Properties p = new Properties();
        try (FileInputStream input = new FileInputStream(file)) { p.load(input); }
        validate(p);
        return p;
    }

    /** Under profile.lock: sync a complete record then atomically replace the visible file. */
    private static void write(File dir, Properties p) throws IOException {
        validate(p);
        File pending = new File(dir, "profile.pending");
        try (FileOutputStream output = new FileOutputStream(pending)) {
            p.store(output, "Synthetic reporting profile - no hardware-derived identifiers");
            output.getFD().sync();
        }
        Files.move(pending.toPath(), new File(dir, "profile.properties").toPath(),
                StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    private static void validate(Properties p) throws IOException {
        try {
            String version = p.getProperty("version");
            if (!"1".equals(version) && !"2".equals(version)) throw new IllegalArgumentException("Unsupported version");
            for (String key : new String[]{"install_id", "incognito_id", "ad_id"})
                match(p, key, "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
            match(p, "android_id", "[0-9a-f]{16}");
            match(p, "crash_id", "[0-9a-f]{32}");
            match(p, "af_uid", "[0-9]+-[0-9]+");
            range(p, "gsf_id", 1, Long.MAX_VALUE);
            if ("1".equals(version)) range(p, "profile", 0, 2);
            else DeviceCatalog.read(p);
            range(p, "locale", 0, 2);
            if ("1".equals(version))
                range(p, "disk_bytes", 110L * 1024 * 1024 * 1024, 230L * 1024 * 1024 * 1024);
            else range(p, "disk_bytes", 1L << 30, 2048L << 30);
            match(p, "font_scale", "1\\.(0|15|3)");
            match(p, "accessibility", "true|false");
            range(p, "install_time", 1, Long.MAX_VALUE);
            range(p, "boot_time", 1, Long.MAX_VALUE);
            range(p, "battery_percent", 30, 94);
            range(p, "ram_used_percent", 25, 59);
            range(p, "disk_used_percent", 15, 74);
            final float noise = Float.parseFloat(p.getProperty("sensor_noise"));
            if (!(noise >= 0 && noise < 0.1f)) throw new IllegalArgumentException("Invalid sensor noise");
            if (!p.getProperty("af_uid").startsWith(p.getProperty("install_time") + "-"))
                throw new IllegalArgumentException("Inconsistent installation time");
            for (String key : p.stringPropertyNames()) {
                if (key.startsWith("incognito.alias.")) {
                    if (!key.substring("incognito.alias.".length()).matches("[0-9a-f]{64}"))
                        throw new IllegalArgumentException("Invalid alias key");
                    String alias = p.getProperty(key);
                    UUID.fromString(alias);
                    if (!"true".equals(p.getProperty("incognito.known." + alias)))
                        throw new IllegalArgumentException("Incomplete alias record");
                } else if (key.startsWith("incognito.known.")) {
                    UUID.fromString(key.substring("incognito.known.".length()));
                    match(p, key, "true");
                }
            }
        } catch (RuntimeException e) {
            // A corrupt record must not silently rotate identity or reveal actual attributes.
            throw new IOException("Invalid stored synthetic profile", e);
        }
    }

    private static void range(Properties p, String key, long min, long max) {
        final long value = Long.parseLong(p.getProperty(key));
        if (value < min || value > max) throw new IllegalArgumentException("Invalid " + key);
    }

    private static void match(Properties p, String key, String pattern) {
        if (!p.getProperty(key, "").matches(pattern)) throw new IllegalArgumentException("Invalid " + key);
    }

}
