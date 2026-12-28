# Java quickstart

Needs Java 25 or later. The package is `io.github.h3xc4t:charon:0.1.1` on
[Maven Central](https://central.sonatype.com/artifact/io.github.h3xc4t/charon),
for Maven, Gradle and other build tools. This guide needs only its jar:

```sh
curl -fsSO https://repo1.maven.org/maven2/io/github/h3xc4t/charon/0.1.1/charon-0.1.1.jar
```

Put this in `Hello.java`:

```java
import io.github.h3xc4t.charon.CharonException;
import io.github.h3xc4t.charon.Engine;
import io.github.h3xc4t.charon.ErrorKind;
import io.github.h3xc4t.charon.OpenMode;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

void main() throws Exception {
    try (var engine = new Engine()) {
        var path = Path.of("notes.txt");
        try (var file = engine.open(
                path, OpenMode.READ, OpenMode.WRITE, OpenMode.CREATE, OpenMode.TRUNCATE)) {
            file.write("hello from charon\n".getBytes(), 0).join();
            IO.print(new String(file.read(64, 0).join()));
        }

        // The future of a canceled operation still tells how it ended.
        var nap = engine.sleep(Duration.ofMinutes(1));
        try {
            nap.get(100, TimeUnit.MILLISECONDS);
        } catch (TimeoutException late) {
            nap.cancel(true);
        }
        try {
            nap.join();
        } catch (CompletionException error) {
            if (error.getCause() instanceof CharonException cause
                    && cause.kind() == ErrorKind.CANCELED) {
                IO.println("canceled after 100 ms");
            }
        }
    }
}
```

```sh
java --enable-native-access=ALL-UNNAMED -cp charon-0.1.1.jar Hello.java
```

Next: the [Java binding](../../bindings/java/README.md).
