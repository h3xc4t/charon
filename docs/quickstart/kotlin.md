# Kotlin quickstart

Needs Kotlin 2.5 and Java 25 or later. The package will be published as
`io.github.h3xc4t:charon-kotlin`, after the first release. Until then,
[build the package](README.md#build-the-packages) `java`, which has both, then
unpack it in an empty directory:

```sh
unzip -q "$CHARON"/bindings/target/packages/charon-maven-*.zip
```

Put this in `Hello.kt`:

```kotlin
import io.github.h3xc4t.charon.Engine
import io.github.h3xc4t.charon.OpenMode
import io.github.h3xc4t.charon.kotlin.await
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import java.nio.file.Path
import java.time.Duration

fun main() =
    Engine().use { engine ->
        runBlocking {
            val path = Path.of("notes.txt")
            engine.open(path, OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE, OpenMode.TRUNCATE).use { file ->
                file.write("hello from charon\n".encodeToByteArray(), 0).await()
                print(file.read(64, 0).await().decodeToString())
            }

            // Cancelling a coroutine cancels its operation.
            withTimeoutOrNull(100) { engine.sleep(Duration.ofMinutes(1)).await() }
                ?: println("canceled after 100 ms")
        }
    }
```

```sh
JARS=$(echo io/github/h3xc4t/charon*/*/charon*[0-9].jar "$CHARON"/bindings/java/target/jars/kotlinx-coroutines-*.jar | tr ' ' ':')
kotlinc Hello.kt -classpath "$JARS" -include-runtime -d hello.jar
java --enable-native-access=ALL-UNNAMED -cp "$JARS:hello.jar" HelloKt
```

Next: the [Kotlin binding](../../bindings/kotlin/README.md).
