/*
 * Copyright 2026 Morphe.
 * https://github.com/MorpheApp/morphe-patches
 *
 * See the included NOTICE file for GPLv3 Section 7 terms that apply to this code.
 */

package app.morphe.extension.reddit.patches.banevasion;

import android.content.Context;
import android.util.Log;

import java.io.File;

/** attachBaseContext runs before app providers, SDK startup and network requests. */
public final class AndroidProfile {
    // Startup runs before shared settings are available, so failures use Android logging.
    static final String LOG_TAG = "MorpheBanEvasion";

    private static final String PROFILE_DIRECTORY = "synthetic-fingerprint-v1";

    private AndroidProfile() {
    }

    public static void initialize(Context context) {
        try {
            File privateStorage = context.getNoBackupFilesDir();
            if (privateStorage == null) {
                throw new IllegalStateException("Private profile storage unavailable");
            }
            PersistentProfile.initialize(new File(privateStorage, PROFILE_DIRECTORY));
        } catch (RuntimeException ex) {
            Log.e(LOG_TAG, "initialize synthetic profile failure", ex);
            // Continuing startup without the profile could expose original reporting values.
            throw ex;
        }
    }
}
