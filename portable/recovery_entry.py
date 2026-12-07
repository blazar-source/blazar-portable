"""Distinct windowed-package entry point; never opens the wizard.

Source only in increment 7A. A future release must package this with a GUI PE
subsystem, pywin32, and portable-recovery-package.json before enrollment works.
"""
import argparse
from pathlib import Path
from portable.tunnel_recovery import run


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', type=Path)
    parser.add_argument('command', choices=['tunnel-recovery-run', 'uninstall-cleanup', 'upgrade-prepare', 'upgrade-resume'])
    args = parser.parse_args(argv)
    if args.command in ('upgrade-prepare', 'upgrade-resume'):
        if args.config is not None:
            parser.error('installer maintenance does not accept --config')
        from portable.tunnel_upgrade import run as maintenance
        return maintenance(args.command)
    if args.command == 'uninstall-cleanup':
        if args.config is not None:
            parser.error('uninstall-cleanup does not accept --config')
        from portable.tunnel_uninstall import run as cleanup
        return cleanup()
    if args.config is None:
        parser.error('tunnel-recovery-run requires --config')
    return run(args.config.absolute())


if __name__ == '__main__':
    raise SystemExit(main())
