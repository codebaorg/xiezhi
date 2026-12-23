package io.xzhi.archunit;

/** Entry point for the standalone ArchUnit runner. */
public final class Main {
    private Main() {}

    public static void main(String[] args) {
        int exitCode = new Cli().run(args, System.out, System.err);
        System.exit(exitCode);
    }
}
