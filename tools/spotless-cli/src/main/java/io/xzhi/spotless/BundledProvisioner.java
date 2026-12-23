package io.xzhi.spotless;

import com.diffplug.spotless.Provisioner;
import java.io.File;
import java.net.URL;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Offline Spotless provisioner: every Maven coordinate requested by Spotless is satisfied by the
 * already-shaded fat JAR (or, during development, the current classpath JARs). Nothing is fetched
 * from the network and no external cache is required.
 */
final class BundledProvisioner implements Provisioner {
    private final Set<File> jars;

    BundledProvisioner() {
        Set<File> resolved = new LinkedHashSet<>();
        try {
            URL location = Main.class.getProtectionDomain().getCodeSource().getLocation();
            File self = new File(location.toURI());
            if (self.isFile() && self.getName().endsWith(".jar")) {
                resolved.add(self);
            }
        } catch (Exception ignored) {
            // fall back to java.class.path
        }
        if (resolved.isEmpty()) {
            String classpath = System.getProperty("java.class.path", "");
            for (String entry : classpath.split(Pattern.quote(File.pathSeparator))) {
                if (entry.isEmpty()) {
                    continue;
                }
                File candidate = new File(entry);
                if (candidate.isFile() && candidate.getName().endsWith(".jar")) {
                    resolved.add(candidate);
                }
            }
        }
        this.jars = resolved;
    }

    @Override
    public Set<File> provisionWithTransitives(boolean withTransitives, Collection<String> coordinates) {
        return new LinkedHashSet<>(jars);
    }
}
