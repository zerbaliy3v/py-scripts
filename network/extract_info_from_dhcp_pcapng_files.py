import pyshark

path = r"C:\Users\0xff12\Desktop\my-pcaps\dhcp.pcap"
def dhcp_host_identifying(path):
    cap = pyshark.FileCapture(f"{path}",display_filter="dhcp")
    for packet in cap:
        try:
            dhcp_type = getattr(packet.dhcp, 'type', 'N/A')
            client_ip = getattr(packet.dhcp, 'ip_client', '0.0.0.0')
            mac_addr  = getattr(packet.dhcp, 'hw_mac_addr', 'N/A')
            hostname  = getattr(packet.dhcp, 'option_hostname', 'Unknown')
            print(f"Packet ID: {packet.number} | DHCP Type: {dhcp_type} Client IP address: {client_ip} -- Client Mac Address: {mac_addr} --> Host Name: {hostname}")
        except Exception as ex:
            print(ex)
            break
        except KeyboardInterrupt:
            print("Exting ... ...")
            break
dhcp_host_identifying(path)
#  ------------------- Example Output ----------------------
# Packet ID: 79716 | DHCP Type: 1 Client IP address: 172.16.13.56 -- Client Mac Address: 02:b2:a9:d2:bb:4d --> Host Name: Unknown
# Packet ID: 80185 | DHCP Type: 1 Client IP address: 172.16.13.49 -- Client Mac Address: 9a:81:41:cb:96:6c --> Host Name: Anthony-s-Galaxy-A30s
# Packet ID: 80657 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 81880 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 91101 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 93270 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 93922 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: d4:38:9c:d8:23:a0 --> Host Name: android-af40d55fd14b1609
# Packet ID: 93923 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: d4:38:9c:d8:23:a0 --> Host Name: android-af40d55fd14b1609
# Packet ID: 95638 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 102022 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 107644 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 107894 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 108765 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 110089 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 34:64:a9:26:7f:e8 --> Host Name: 79-kw
# Packet ID: 116074 | DHCP Type: 1 Client IP address: 172.16.13.30 -- Client Mac Address: c2:27:95:a5:da:d2 --> Host Name: Unknown
# Packet ID: 118672 | DHCP Type: 1 Client IP address: 0.0.0.0 -- Client Mac Address: 9e:92:86:2d:45:fa --> Host Name: Unknown
# Packet ID: 137198 | DHCP Type: 1 Client IP address: 172.16.13.50 -- Client Mac Address: 78:c5:f8:ca:e3:bd --> Host Name: HONOR_9X_Lite-873915690d4
