# Kotlin binding

A provisional binding of charon for Kotlin 2.5 on Java 25 and later. It is not published, and it
may change. It is two functions over the [Java binding](../java/README.md), whose classes Kotlin uses
as they are:

Start with the [quickstart](../../docs/quickstart/kotlin.md).

```kotlin
Engine().use { engine ->
    runBlocking {
        engine.open(Path.of("notes.txt"), OpenMode.READ).use { file ->
            println(file.read(4096, 0).await().decodeToString())
        }
        engine.sleep(Duration.ofSeconds(1)).await()
    }
}
```

Import `io.github.h3xc4t.charon.kotlin.await`. The `await` of `kotlinx.coroutines.future` works
too, but it returns before a cancelled operation has ended, and drops what the operation did.

`listener.acceptStream().consumeAsFlow()` gives the connections as a `Flow`, and closes the stream
once the collection ends.

Cancelling the coroutine cancels its operation. `Engine.close` blocks its thread, so call it
outside a coroutine or with `Dispatchers.IO`.

```sh
python3 check.py JDK_HOME...    # checks the Java binding first. Needs kotlinc and ktlint
```
