"""Echo local fixture bytes without interpreting them."""
import sys

if __name__ == "__main__":
    with open(sys.argv[1], "rb") as source:
        sys.stdout.buffer.write(source.read())
    sys.exit(int(sys.argv[2]))
