"""nmap_table.py: turn an Nmap XML file into tables for your report.

    python3 nmap_table.py practice/lab-scan.xml
    python3 nmap_table.py my-scan.xml --csv ports.csv

It reads the XML that Nmap writes with -oX or -oA, and prints:
  1. one row per open port: host, name, port, service and version, as a Markdown table you can paste
     into your report (or a CSV file with --csv, for Excel or Google Sheets);
  2. a short list of open ports that deserve a closer look, and why.

It only reads a file. It never scans anything. Python 3.8 or newer, standard library only.
"""
from __future__ import annotations

import argparse
import csv
import sys
import xml.etree.ElementTree as ET

# Why some open ports deserve a closer look. Keys are Nmap service names.
WATCH = {
    'ftp': 'FTP sends user names, passwords and files without encryption',
    'telnet': 'Telnet sends everything, passwords included, without encryption',
    'exec': 'Old remote command service (rexec) with weak or no sign-in',
    'login': 'Old remote sign-in service (rlogin) that trusts other machines',
    'shell': 'Old remote shell service (rsh) that trusts other machines',
    'ssh': 'Remote sign-in: check who may reach it and that it is up to date',
    'ms-wbt-server': 'Remote Desktop: a common way in for ransomware when it is reachable',
    'vnc': 'Remote screen control: often weak or no password',
    'mysql': 'Database reachable over the network',
    'postgresql': 'Database reachable over the network',
    'ms-sql-s': 'Database reachable over the network',
    'redis': 'Redis database reachable over the network: often no password at all',
    'mongodb': 'Database reachable over the network',
    'docker': 'Docker remote control without encryption: whoever reaches it controls the host',
    'microsoft-ds': 'Windows file sharing (SMB): check what is shared, and the Windows version',
    'netbios-ssn': 'Windows file sharing (NetBIOS): check what is shared',
    'nfs': 'Network file sharing: check which folders are shared and with whom',
    'rpcbind': 'Lists other remote services running on the machine',
    'snmp': 'Device management: default community strings leak configuration',
    'irc': 'Chat server: unexpected on a business machine',
    'java-rmi': 'Java remote objects: often unsafe when reachable',
}
WEB = {'http', 'https', 'http-proxy', 'http-alt', 'ssl/http'}


def service_text(svc) -> str:
    if svc is None:
        return ''
    parts = [svc.get('product', ''), svc.get('version', '')]
    text = ' '.join(p for p in parts if p)
    if svc.get('extrainfo'):
        text += f' ({svc.get("extrainfo")})'
    return text


def read_scan(path: str) -> tuple[list[dict], dict]:
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError) as err:
        raise SystemExit(f'Cannot read {path} as Nmap XML: {err}')
    if root.tag != 'nmaprun':
        raise SystemExit(f'{path} is XML, but not Nmap output (Nmap writes it with -oX or -oA)')
    rows, hosts = [], {}
    for host in root.findall('host'):
        if host.find('status') is not None and host.find('status').get('state') != 'up':
            continue
        addr = next((a.get('addr') for a in host.findall('address') if a.get('addrtype') in ('ipv4', 'ipv6')), '?')
        name_el = host.find('hostnames/hostname')
        name = name_el.get('name') if name_el is not None else ''
        os_el = host.find('os/osmatch')
        hosts[addr] = {'name': name, 'os': os_el.get('name') if os_el is not None else '', 'open': 0}
        for port in host.findall('ports/port'):
            state = port.find('state').get('state')
            if state != 'open':
                continue
            svc = port.find('service')
            service = svc.get('name', '') if svc is not None else ''
            if svc is not None and svc.get('tunnel') == 'ssl':
                service = 'ssl/' + service
            rows.append({'host': addr, 'name': name, 'port': f'{port.get("portid")}/{port.get("protocol")}',
                         'service': service, 'version': service_text(svc)})
            hosts[addr]['open'] += 1
    info = {'args': root.get('args', ''), 'start': root.get('startstr', ''), 'version': root.get('version', '')}
    return rows, {'hosts': hosts, **info}


def markdown(rows: list[dict]) -> str:
    head = '| Host | Name | Port | Service | Product and version |'
    out = [head, '|:--|:--|:--|:--|:--|']
    for r in rows:
        out.append(f'| {r["host"]} | {r["name"]} | {r["port"]} | {r["service"]} | {r["version"]} |')
    return '\n'.join(out)


def closer_look(rows: list[dict]) -> list[str]:
    notes = []
    for r in rows:
        base = r['service'].replace('ssl/', '')
        why = WATCH.get(base)
        if not why and base in WEB and not r['port'].startswith(('80/', '443/')):
            why = 'Web server on an unusual port: find out what it is (an admin page, a build server)'
        if why:
            notes.append(f'{r["host"]} {r["port"]} {r["service"]}: {why}')
    return notes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description='Turn Nmap XML into report tables.')
    ap.add_argument('xml', help='the XML file Nmap wrote (-oX or -oA)')
    ap.add_argument('--csv', metavar='FILE', help='also save the open ports as a CSV file')
    args = ap.parse_args(argv)
    rows, info = read_scan(args.xml)
    hosts = info['hosts']
    print(f'Scan: {info["args"] or "(no command recorded)"}')
    print(f'Started: {info["start"]}    Nmap {info["version"]}')
    print(f'{len(hosts)} host(s) up, {len(rows)} open port(s)\n')
    print('Hosts')
    for addr, h in hosts.items():
        print(f'  {addr:<16} {h["name"] or "-":<40} {h["open"]:>3} open   {h["os"] or "OS not detected"}')
    print('\nOpen ports (Markdown table: paste it into your notes or report)\n')
    print(markdown(rows))
    notes = closer_look(rows)
    print(f'\nWorth a closer look ({len(notes)}): these are leads, not confirmed vulnerabilities\n')
    for n in notes:
        print(f'  - {n}')
    if args.csv:
        with open(args.csv, 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=['host', 'name', 'port', 'service', 'version'])
            w.writeheader()
            w.writerows(rows)
        print(f'\nSaved {len(rows)} rows to {args.csv}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
