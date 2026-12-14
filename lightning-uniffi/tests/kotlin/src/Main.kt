package ldktest

fun main(args: Array<String>) {
    registerLifecycleTests()
    registerMessageTests()
    registerGcTests()
    registerErrorTests()
    registerValueTests()
    registerBackgroundTests()
    registerNetTests()
    registerNewApiTests()
    registerHandleTests()
    registerNativeThreadTests()
    registerFinisherTests()
    registerWeakReferenceTests()
    val rc = runTests(args)
    System.out.flush()
    // Rust-spawned and daemon threads must not keep the JVM alive (or change the exit code).
    Runtime.getRuntime().halt(rc)
}
