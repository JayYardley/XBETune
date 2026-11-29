from .cli import main

if __name__ == "__main__":      # guard: multiprocessing "spawn" (Windows/macOS) re-imports this module
    main()
