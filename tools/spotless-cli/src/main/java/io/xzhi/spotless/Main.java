package io.xzhi.spotless;

/** Entry point for the standalone Spotless CLI. */
public final class Main {
    private Main() {}

    public static void main(String[] args) {
        int exitCode = new Cli().run(args, System.out, System.err);
        System.exit(exitCode);
    }
}
