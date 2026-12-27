# Java quickstart

Needs Java 25 or later. The package will be published as
`io.github.h3xc4t:charon`, after the first release. Until then,
[build the package](README.md#build-the-packages) `java`, then unpack it in an
empty directory:

```sh
unzip -q "$CHARON"/bindings/target/packages/charon-maven-*.zip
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
java --enable-native-access=ALL-UNNAMED \
  -cp "$(echo io/github/h3xc4t/charon/*/charon-*[0-9].jar)" Hello.java
```

Next: the [Java binding](../../bindings/java/README.md).
