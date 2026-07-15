#!/usr/bin/env python3

# Встроенные библиотеки
import argparse
import ipaddress
import sys
import os
import logging

# Отключаем предупреждения Scapy до её импорта
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# Сторонние библиотеки
from scapy.all import Ether, ARP, srp, conf, get_if_list

# Настройки Scapy
conf.verb = 0 


def check_root():
    """Проверяет наличие привилегий суперпользователя (root)."""
    if os.geteuid() != 0:
        print("[!] Ошибка: Для выполнения ARP-запросов требуются права root.", file=sys.stderr)
        print("[*] Попробуйте запустить утилиту через sudo.", file=sys.stderr)
        sys.exit(1)


def validate_ip(ip):
    """Проверяет корректность введенного IP-адреса или подсети."""
    try:
        ipaddress.ip_network(ip, strict=False)
    except ValueError:
        print(f"[!] Ошибка: Неверный формат IP-адреса или подсети: '{ip}'", file=sys.stderr)
        sys.exit(1)


def validate_interface(interface):
    """Проверяет наличие указанного сетевого интерфейса в системе."""
    available_interfaces = get_if_list()
    if interface not in available_interfaces:
        print(f"[!] Ошибка: Интерфейс '{interface}' не найден.", file=sys.stderr)
        print(f"[*] Доступные интерфейсы: {', '.join(available_interfaces)}", file=sys.stderr)
        sys.exit(1)


def get_mac_vendor(mac_address):
    """Определяет производителя оборудования по MAC-адресу (OUI)."""
    try:
        vendor = conf.manufdb._resolve_MAC(mac_address)
        return vendor if vendor != mac_address else "Unknown"
    except Exception:
        return "Unknown"


def arp_scanner(interface, target, timeout, inter, ip_spoof):
    """Выполняет ARP-сканирование указанной цели."""
    try:
        print(f"[*] Сканирование {target} на интерфейсе {interface}...")
        
        # Если передан ip_spoof, подменяем адрес источника (psrc)
        if ip_spoof:
            arp_packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target, psrc=ip_spoof)
        else:
            arp_packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
            
        answered, _ = srp(arp_packet, timeout=timeout, iface=interface, inter=inter, verbose=False)

        hosts = []
        for sent, received in answered:
            ip = received[ARP].psrc
            mac = received[Ether].src
            vendor = get_mac_vendor(mac)
            hosts.append((ip, mac, vendor))
            
        return hosts

    except Exception as e:
        print(f"[!] Внутренняя ошибка при сканировании: {e}", file=sys.stderr)
        return []


def main():
    parser = argparse.ArgumentParser(
        description="Утилита для ARP-сканирования локальной сети (Layer 2 Discovery).",
        epilog="Пример использования: sudo %(prog)s -t 192.168.1.0/24 -i eth0"
    )
    
    parser.add_argument("-t", "--target", required=True, 
                        help="Целевой IP-адрес или диапазон подсети (например, 10.10.10.0/24)")
    parser.add_argument("-i", "--interface", required=True, 
                        help="Сетевой интерфейс для отправки пакетов (например, eth0, wlan0)")
    parser.add_argument("--timeout", type=int, default=3, 
                        help="Таймаут ожидания ответа в секундах (по умолчанию: 3)")
    parser.add_argument("--inter", type=float, default=0.01, 
                        help="Задержка между отправкой пакетов в секундах (по умолчанию: 0.01)")
    parser.add_argument("--ip-spoof", 
                        help="IP, указанный в пакетах (вызывает массовое отравление ARP-кэша. Активное воздействие на сеть!)")

    # Если скрипт запущен без аргументов, выводим справку
    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)
      
    args = parser.parse_args()
    
    # Предварительные проверки
    check_root()
    validate_ip(args.target)  
    validate_interface(args.interface)
    
    if args.ip_spoof:
        confirm = input(f"[!] Вы указали --ip-spoof {args.ip_spoof}. Это активное воздействие на ARP-кэш сети, а не пассивное сканирование. Продолжить? (y/n): ")
        if confirm.lower() != "y":
                sys.exit(0)
        validate_ip(args.ip_spoof)

    # Запуск сканирования
    try:
        hosts = arp_scanner(args.interface, args.target, args.timeout, args.inter, args.ip_spoof)

        if hosts:
            print(f"\n[*] Найдено активных хостов: {len(hosts)}\n")
            print(f"{'IP-адрес':<18} | {'MAC-адрес':<19} | {'Производитель'}")
            print("-" * 65)
            for ip, mac, vendor in hosts:
                print(f"{ip:<18} | {mac:<19} | {vendor}")
            print()
        else:
            print("[!] Хосты не найдены. Проверьте диапазон IP-адресов и подключение сети.")
            
    except KeyboardInterrupt:
        print("\n[!] Сканирование прервано пользователем (Ctrl+C). Выход...", file=sys.stderr)
        sys.exit(0)


if __name__ == "__main__":
    main()
