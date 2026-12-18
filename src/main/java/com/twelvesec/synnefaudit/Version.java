package com.twelvesec.synnefaudit;

import java.io.InputStream;
import java.util.Properties;

/**
 * Tool version, sourced from pom.xml {@code <version>} via Maven resource filtering
 * ({@code synnefaudit-version.properties}). Falls back to "dev" when running from unfiltered sources.
 */
public final class Version {

    private static final String VERSION;
    private static final String BUILD_TIME;

    static {
        String v = null;
        String t = null;
        try (InputStream in = Version.class.getResourceAsStream("/synnefaudit-version.properties")) {
            if (in != null) {
                Properties p = new Properties();
                p.load(in);
                v = p.getProperty("version");
                t = p.getProperty("build.time");
            }
        } catch (Exception ignored) {
        }
        VERSION = (v == null || v.isBlank() || v.startsWith("${")) ? "dev" : v.trim();
        BUILD_TIME = (t == null || t.isBlank() || t.startsWith("${")) ? null : t.trim();
    }

    private Version() {
    }

    public static String version() {
        return VERSION;
    }

    public static String buildTime() {
        return BUILD_TIME;
    }

    /** e.g. "1.0.0 (built 2026-12-16T12:00:00Z)". */
    public static String display() {
        return VERSION + (BUILD_TIME != null ? " (built " + BUILD_TIME + ")" : "");
    }
}
