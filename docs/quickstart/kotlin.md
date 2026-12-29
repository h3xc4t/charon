# Kotlin quickstart

Needs Kotlin 2.5 and Java 25 or later. The package is
`io.github.h3xc4t:charon-kotlin:0.1.2` on
[Maven Central](https://central.sonatype.com/artifact/io.github.h3xc4t/charon-kotlin).
Build tools fetch the packages it needs. Without one, fetch the jars:

```sh
curl -fsSO https://repo1.maven.org/maven2/io/github/h3xc4t/charon/0.1.2/charon-0.1.2.jar
curl -fsSO https://repo1.maven.org/maven2/io/github/h3xc4t/charon-kotlin/0.1.2/charon-kotlin-0.1.2.jar
curl -fsSO https://repo1.maven.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.11.0/kotlinx-coroutines-core-jvm-1.11.0.jar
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
JARS=charon-0.1.2.jar:charon-kotlin-0.1.2.jar:kotlinx-coroutines-core-jvm-1.11.0.jar
kotlinc Hello.kt -classpath "$JARS" -include-runtime -d hello.jar
java --enable-native-access=ALL-UNNAMED -cp "$JARS:hello.jar" HelloKt
```

Next: the [Kotlin binding](../../bindings/kotlin/README.md).
