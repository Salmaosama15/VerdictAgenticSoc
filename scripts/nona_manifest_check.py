"""Validate local offline run scope without any LLM call or raw log disclosure."""

import argparse
from pathlib import Path

from verdict.layer1_perception.run_scope import open_run_scope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('db', type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--inventory-policy', required=True, type=Path)
    parser.add_argument('--hosts', nargs='+', required=True)
    parser.add_argument('--start', required=True)
    parser.add_argument('--end', required=True)
    args = parser.parse_args()
    scope = open_run_scope(args.db, args.manifest, args.inventory_policy,
                           authorized_hosts=args.hosts, start=args.start, end=args.end)
    print('Run:', scope.run_id)
    print('Authorized hosts:', sorted(scope.hosts))
    print('Scope:', scope.start, scope.end)
    print('Excluded shared addresses:', sorted(scope.inventory.non_unique_addresses))
    print('Unique registered addresses:', len(scope.inventory.ip_to_hosts))
    print('RUN SCOPE VALIDATED; no external calls; positive pivot not asserted')


if __name__ == '__main__':
    main()
