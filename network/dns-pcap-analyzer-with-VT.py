import pyshark
import vt
import time

#if show error use this coode: CMD: set PYTHONIOENCODING=utf-8 
#for PS: $env:PYTHONIOENCODING="utf-8"
#and then run it

client = vt.Client("past apikey here from https://www.virustotal.com/gui/user/your_username/apikey")

def vt_scan(domain_name):
    try: 
        domain = client.get_object(f"/domains/{domain_name}")
        print(f"Domain: {domain.id}")
        print(f"\tmalicious: {domain.last_analysis_stats['malicious']}")
        print(f"\tsuspicious: {domain.last_analysis_stats['suspicious']}")
        print(f"\tundetected: {domain.last_analysis_stats['undetected']}\n")
    except Exception as ex :
        return
#change file path !!!
cap = pyshark.FileCapture(r"C:\Users\pcaplication\Desktop\test.pcapng",display_filter="dns")
for packet in cap:
    try:
        print(f"[{packet.sniff_time }] Packet Number: [{ packet.number }] Source: {packet.ip.src } Destination: { packet.ip.dst } Query Name: {packet.dns.qry_name}")
        vt_scan(packet.dns.qry_name)
        time.sleep(1) 
    except AttributeError:
        pass
    except KeyboardInterrupt:
        print("Exting ... ...")
        client.close()
        break
client.close()
