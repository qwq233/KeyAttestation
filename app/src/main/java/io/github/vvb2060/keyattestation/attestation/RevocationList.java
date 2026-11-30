package io.github.vvb2060.keyattestation.attestation;

import android.net.ConnectivityManager;
import android.util.AtomicFile;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.google.common.io.ByteStreams;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.regex.Pattern;

import io.github.vvb2060.keyattestation.AppApplication;
import io.github.vvb2060.keyattestation.R;

public record RevocationList(String status, String reason) {
    private static final String STATUS_URL = "https://android.googleapis.com/attestation/status";
    private static final int MAX_BYTES = 2 * 1024 * 1024;
    private static final int TIMEOUT_MS = 5_000;
    private static final Pattern SERIAL_NUMBER = Pattern.compile("[a-f1-9][a-f0-9]*");
    private static final MutableLiveData<Boolean> UPDATES = new MutableLiveData<>();

    private static class LocalData {
        private static final AtomicFile CACHE = new AtomicFile(
                new File(AppApplication.app.getFilesDir(), "attestation-status.json"));
        private static volatile JSONObject entries = loadLocal(CACHE);

        static {
            new Thread(RevocationList::refresh, "RevocationList").start();
        }
    }

    public static LiveData<Boolean> updates() {
        return UPDATES;
    }

    private static JSONObject loadLocal(AtomicFile cache) {
        try (var input = cache.openRead()) {
            return parse(read(input));
        } catch (FileNotFoundException ignored) {
        } catch (IOException | JSONException e) {
            Log.w(AppApplication.TAG, "Unable to read the cached revocation list", e);
        }
        try (var input = AppApplication.app.getResources().openRawResource(R.raw.status)) {
            return parse(read(input));
        } catch (IOException | JSONException e) {
            throw new IllegalStateException("Unable to read the bundled revocation list", e);
        }
    }

    private static void refresh() {
        var connectivity = AppApplication.app.getSystemService(ConnectivityManager.class);
        if (connectivity == null || connectivity.getActiveNetwork() == null) return;

        try {
            byte[] data = download();
            var entries = parse(data);
            var cache = LocalData.CACHE;
            var output = cache.startWrite();
            try {
                output.write(data);
                output.getFD().sync();
            } catch (IOException e) {
                cache.failWrite(output);
                throw e;
            }
            cache.finishWrite(output);
            // AtomicFile logs commit failures without throwing.
            try (var input = cache.openRead()) {
                if (!Arrays.equals(data, read(input))) {
                    throw new IOException("Unable to commit the revocation list");
                }
            }
            LocalData.entries = entries;
            UPDATES.postValue(true);
        } catch (IOException | JSONException e) {
            Log.w(AppApplication.TAG, "Unable to refresh the revocation list", e);
        }
    }

    private static byte[] download() throws IOException {
        var timestamp = System.currentTimeMillis(); // Avoid CDN caches.
        var connection = (HttpURLConnection) new URL(STATUS_URL + "?" + timestamp).openConnection();
        connection.setUseCaches(false);
        connection.setRequestProperty("Cache-Control", "max-age=0, no-cache, no-store, must-revalidate");
        connection.setRequestProperty("Pragma", "no-cache");
        connection.setRequestProperty("Expires", "0");
        connection.setConnectTimeout(TIMEOUT_MS);
        connection.setReadTimeout(TIMEOUT_MS);
        connection.setInstanceFollowRedirects(false);
        try {
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                throw new IOException("Unexpected revocation list HTTP response: " + connection.getResponseCode());
            }
            try (var input = connection.getInputStream()) {
                return read(input);
            }
        } finally {
            connection.disconnect();
        }
    }

    private static byte[] read(InputStream input) throws IOException {
        byte[] data = ByteStreams.toByteArray(ByteStreams.limit(input, MAX_BYTES + 1L));
        if (data.length > MAX_BYTES) throw new IOException("Revocation list is too large");
        return data;
    }

    private static JSONObject parse(byte[] data) throws JSONException {
        var entries = new JSONObject(new String(data, StandardCharsets.UTF_8)).getJSONObject("entries");
        for (var keys = entries.keys(); keys.hasNext(); ) {
            var serial = keys.next();
            var status = entries.getJSONObject(serial).getString("status");
            if (!SERIAL_NUMBER.matcher(serial).matches()
                    || (!"REVOKED".equals(status) && !"SUSPENDED".equals(status))) {
                throw new JSONException("Invalid revocation entry: " + serial);
            }
        }
        return entries;
    }

    static JSONObject snapshot() {
        return LocalData.entries;
    }

    static RevocationList get(JSONObject entries, BigInteger serialNumber) {
        var entry = entries.optJSONObject(serialNumber.toString(16));
        return entry == null ? null : new RevocationList(
                entry.optString("status"), entry.optString("reason", "UNSPECIFIED"));
    }

    @NonNull
    @Override
    public String toString() {
        return "Status: " + status + ", Reason: " + reason;
    }
}
