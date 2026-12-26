package app.morphe.extension.reddit.patches.banevasion;

import org.junit.Test;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;
import static org.junit.Assert.*;

public class DeviceCatalogTest {
    private static Properties stored(int index) {
        Properties result = new Properties();
        result.setProperty("version", "2");
        DeviceCatalog.populate(result, new SecureRandom() {
            @Override public int nextInt(int bound) {
                assertEquals(DeviceCatalog.size(), bound);
                return index;
            }
        });
        return result;
    }

    @Test
    public void everyModelCanBeSelectedAndRoundTripsItsCompleteSnapshot() {
        assertTrue(DeviceCatalog.size() >= 50);
        Set<String> ids = new HashSet<>();
        Set<String> models = new HashSet<>();
        Set<String> brands = new HashSet<>();
        for (int i = 0; i < DeviceCatalog.size(); i++) {
            Properties expected = DeviceCatalog.at(i);
            Properties saved = stored(i);
            assertEquals(expected, DeviceCatalog.read(saved));
            assertTrue(ids.add(expected.getProperty("id")));
            assertTrue(models.add(expected.getProperty("manufacturer") + ";" + expected.getProperty("model")));
            brands.add(expected.getProperty("manufacturer"));
            assertTrue(Long.parseLong(expected.getProperty("disk_bytes")) > 0);
            assertTrue(expected.getProperty("source_url").startsWith("https://www.gsmarena.com/"));
        }
        assertTrue("Expected several manufacturers", brands.size() >= 5);
    }

    @Test
    public void catalogueUpdatesCannotChangeASavedSnapshot() {
        Properties saved = stored(0);
        saved.setProperty("device.catalog_sha256", "0".repeat(64));
        saved.setProperty("device.id", "gsmarena-999999");
        saved.setProperty("device.source_url", "https://www.gsmarena.com/saved_phone-999999.php");
        saved.setProperty("device.model", "Previously saved phone");
        Properties before = (Properties) saved.clone();
        assertEquals("Previously saved phone", DeviceCatalog.read(saved).getProperty("model"));
        assertEquals(before, saved);
    }

    @Test
    public void invalidSnapshotsFailInsteadOfSelectingAnotherModel() {
        Properties absent = stored(0);
        absent.remove("device.width_px");
        assertThrows(IllegalArgumentException.class, () -> DeviceCatalog.read(absent));
        Properties mismatch = stored(0);
        mismatch.setProperty("device.sdk_int", "99");
        assertThrows(IllegalArgumentException.class, () -> DeviceCatalog.read(mismatch));
        Properties changedDisk = stored(0);
        changedDisk.setProperty("disk_bytes", "1");
        assertThrows(IllegalArgumentException.class, () -> DeviceCatalog.read(changedDisk));
    }

    @Test
    public void allOriginalProfilesKeepTheirLegacyValuesAndStorageFormat() {
        String[] models = {"Pixel 6", "Pixel 7", "Pixel 7 Pro"};
        String[] codes = {"oriole", "panther", "cheetah"};
        for (int i = 0; i < 3; i++) {
            Properties saved = new Properties();
            saved.setProperty("version", "1");
            saved.setProperty("profile", Integer.toString(i));
            saved.setProperty("disk_bytes", Long.toString(110L << 30));
            Properties before = (Properties) saved.clone();
            Properties legacy = DeviceCatalog.read(saved);
            assertEquals(models[i], legacy.getProperty("model"));
            assertEquals(codes[i], legacy.getProperty("device"));
            assertEquals("Google", legacy.getProperty("manufacturer"));
            assertEquals("14", legacy.getProperty("release"));
            assertEquals("AP1A.240505.004", legacy.getProperty("build_id"));
            assertEquals("11583682", legacy.getProperty("incremental"));
            assertEquals(before, saved);
        }
    }
}
