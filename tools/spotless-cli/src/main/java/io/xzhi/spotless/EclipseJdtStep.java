package io.xzhi.spotless;

import com.diffplug.spotless.FormatterStep;
import com.diffplug.spotless.extra.glue.jdt.EclipseJdtFormatterStepImpl;
import java.io.File;
import java.util.Collections;
import java.util.Properties;

/**
 * Adapter that mounts Spotless' official Eclipse JDT formatter implementation
 * ({@code EclipseJdtFormatterStepImpl} from spotless-lib-extra) as a {@link FormatterStep}.
 *
 * <p>Spotless 3.1.1's public {@code EclipseJdtFormatterStep.Builder} resolves its Eclipse
 * artifacts through Equo P2 at runtime, which would require network/cache outside the fat JAR.
 * xzhi locks and shades the same Eclipse JDT core version (3.40.0, Eclipse 4.34) so the formatter
 * runs fully offline on the private trimmed JRE 21.</p>
 */
final class EclipseJdtStep implements FormatterStep {
    private static final long serialVersionUID = 1L;

    private final Properties properties;
    private transient EclipseJdtFormatterStepImpl delegate;

    EclipseJdtStep(Properties properties) {
        this.properties = properties;
    }

    @Override
    public String getName() {
        return "eclipse jdt formatter";
    }

    @Override
    public String format(String rawUnix, File file) throws Exception {
        if (delegate == null) {
            delegate = new EclipseJdtFormatterStepImpl(properties, Collections.emptyMap());
        }
        return delegate.format(rawUnix, file);
    }

    @Override
    public void close() {
        delegate = null;
    }
}
