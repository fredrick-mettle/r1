"""ioslab - observation-first iOS security research toolkit for hardware you own.

The package is split so that every analysis routine works on files alone:

    ioslab.device    device connection (needs the optional `device` extra)
    ioslab.collect   collection drivers, writes into an artifact Run
    ioslab.analyze   pure-stdlib parsers for crash logs, syslog, pcaps, backups,
                     configuration profiles
    ioslab.report    renders a run into a markdown report
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
