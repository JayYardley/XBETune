"""Frozen Windows entry point; source installs can continue using python -m xbetune."""
from multiprocessing import freeze_support


def main():
    freeze_support()
    from xbetune.gui import main as run_gui
    run_gui()


if __name__ == "__main__":
    main()
