/*
 * Copyright 2026 Morphe.
 * https://github.com/MorpheApp/morphe-patches
 *
 * See the included NOTICE file for GPLv3 Section 7 terms that apply to this code.
 */

package app.morphe.extension.reddit.patches.banevasion;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import app.morphe.extension.shared.utils.HashUtils;

/** Exercises real OS file locking and restart behavior in independent JVM processes. */
public class PersistentProfileTest {
    private static final int WORKER_TIMEOUT_SECONDS = 20;

    @Rule
    public final TemporaryFolder storage = new TemporaryFolder();

    private final List<Process> workers = new ArrayList<>();

    @After
    public void stopWorkers() {
        for (Process worker : workers) {
            if (worker.isAlive()) worker.destroyForcibly();
        }
    }

    private Process start(String mode, Path directory, String... extras) throws Exception {
        // Gradle's test worker classpath can contain only its bootstrap jar.
        Set<String> classpath = new LinkedHashSet<>(Arrays.asList(
                System.getProperty("java.class.path").split(File.pathSeparator)));
        for (Class<?> type : new Class<?>[]{PersistentProfileTest.class, PersistentProfile.class, HashUtils.class}) {
            classpath.add(new File(type.getProtectionDomain().getCodeSource().getLocation().toURI()).getPath());
        }
        List<String> command = new ArrayList<>(Arrays.asList(
                new File(System.getProperty("java.home"), "bin/java").getPath(), "-cp",
                String.join(File.pathSeparator, classpath), Worker.class.getName(), mode, directory.toString()));
        command.addAll(Arrays.asList(extras));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        workers.add(process);
        return process;
    }

    private static String finish(Process process, boolean success) throws Exception {
        assertTrue("Worker timed out", process.waitFor(WORKER_TIMEOUT_SECONDS, TimeUnit.SECONDS));
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals("Unexpected worker result: " + output, success, process.exitValue() == 0);
        return output;
    }

    private Path profilePath(String name) {
        return storage.getRoot().toPath().resolve(name);
    }

    @Test
    public void concurrentProcessesAndRestartsRetainEveryReportedField() throws Exception {
        Path shared = profilePath("shared");
        List<Process> processes = new ArrayList<>();
        for (int i = 0; i < 12; i++) processes.add(start("snapshot", shared));
        String first = finish(processes.get(0), true);
        for (int i = 1; i < processes.size(); i++) assertEquals(first, finish(processes.get(i), true));
        Path stored = shared.resolve("profile.properties");
        byte[] saved = Files.readAllBytes(stored);
        for (int i = 0; i < 8; i++) assertEquals(first, finish(start("snapshot", shared), true));
        assertArrayEquals("Reload rewrote the profile", saved, Files.readAllBytes(stored));
        assertFalse(new String(saved, StandardCharsets.ISO_8859_1).contains("saved-incognito-state"));
    }

    @Test
    public void isolatedInstallationsReceiveIndependentIdentifiers() throws Exception {
        Set<String> identifiers = new HashSet<>();
        for (int i = 0; i < 16; i++) {
            identifiers.add(finish(start("installId", profilePath("install-" + i)), true));
        }
        assertEquals(16, identifiers.size());
    }

    @Test
    public void runningProcessesRecognizeNewAliasesAndRestoredAliasesStayStable() throws Exception {
        Path shared = profilePath("shared");
        Process watcher = start("watch", shared);
        // Use files as a bounded rendezvous so a failed child cannot block readLine indefinitely.
        Path ready = shared.resolve("watcher.ready");
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WORKER_TIMEOUT_SECONDS);
        while (!Files.exists(ready) && watcher.isAlive() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        assertTrue("Watcher did not initialize", Files.exists(ready));
        String alias = finish(start("alias", shared, "new-incognito-state"), true).trim();
        try (OutputStreamWriter writer = new OutputStreamWriter(watcher.getOutputStream(), StandardCharsets.UTF_8)) {
            writer.write(alias + "\n");
        }
        assertEquals(alias, finish(watcher, true).trim());
        assertEquals(alias, finish(start("alias", shared, alias), true).trim());
        assertNotEquals(alias, finish(start("alias", shared, "explicit-reset-state"), true).trim());
    }

    @Test
    public void interruptedWritesDoNotReplaceCommittedValues() throws Exception {
        Path shared = profilePath("shared");
        String first = finish(start("snapshot", shared), true);
        Files.write(shared.resolve("profile.pending"), "incomplete".getBytes(StandardCharsets.UTF_8));
        assertEquals(first, finish(start("snapshot", shared), true));
    }

    @Test
    public void corruptStorageFailsWithoutReplacingTheStoredIdentity() throws Exception {
        Path corrupt = profilePath("corrupt");
        Files.createDirectories(corrupt);
        byte[] broken = "version=1\ninstall_id=broken\n".getBytes(StandardCharsets.UTF_8);
        Path stored = corrupt.resolve("profile.properties");
        Files.write(stored, broken);
        assertTrue(finish(start("snapshot", corrupt), false).contains("Invalid stored synthetic profile"));
        assertArrayEquals(broken, Files.readAllBytes(stored));
        assertFalse(Files.exists(corrupt.resolve("profile.pending")));
    }

    @Test
    public void unavailableStorageAndMissingInitializationFail() throws Exception {
        Path blocked = profilePath("not-a-directory");
        Files.write(blocked, new byte[]{1});
        assertTrue(finish(start("snapshot", blocked), false).contains("Cannot load or persist synthetic profile"));
        assertTrue(finish(start("uninitialized", profilePath("unused")), false)
                .contains("Synthetic profile must be initialized before reporting"));
        assertFalse(Files.exists(profilePath("unused")));
    }

    @Test
    public void clearingStorageCreatesANewInstallation() throws Exception {
        Path installation = profilePath("installation");
        String before = finish(start("installId", installation), true);
        Files.delete(installation.resolve("profile.properties"));
        assertNotEquals(before, finish(start("installId", installation), true));
    }

    /** Standalone child JVM entry point; it deliberately does not initialize JUnit. */
    public static final class Worker {
        public static void main(String[] args) throws Exception {
            if (args[0].equals("uninitialized")) {
                System.out.println(Fingerprint.INSTALL_ID);
                return;
            }
            File directory = new File(args[1]);
            PersistentProfile.initialize(directory);
            switch (args[0]) {
                case "installId" -> System.out.println(Fingerprint.INSTALL_ID);
                case "alias" -> System.out.println(Fingerprint.incognito(args[2]));
                case "watch" -> {
                    Files.createFile(new File(directory, "watcher.ready").toPath());
                    String alias = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
                    System.out.println(Fingerprint.header("Client-Vendor-ID", alias));
                }
                default -> snapshot();
            }
        }

        private static void snapshot() throws Exception {
            for (Class<?> type : new Class<?>[]{Fingerprint.class, SdkFingerprint.class}) {
                Field[] fields = type.getFields();
                Arrays.sort(fields, Comparator.comparing(Field::getName));
                for (Field field : fields) {
                    if (!Modifier.isStatic(field.getModifiers())) continue;
                    Object value = field.get(null);
                    System.out.println(type.getSimpleName() + "." + field.getName() + "="
                            + (value instanceof Object[] ? Arrays.toString((Object[]) value) : value));
                }
            }
            System.out.println("sensors=" + SdkFingerprint.sensors());
            System.out.println("dimensions=" + SdkFingerprint.dimensions());
            System.out.println("installDate=" + SdkFingerprint.installDate());
            System.out.println("incognito=" + Fingerprint.incognito("saved-incognito-state"));
        }
    }
}
