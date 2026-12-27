import sys

def main(argv):
    for n, a in enumerate(argv):
        print(n, a)
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
