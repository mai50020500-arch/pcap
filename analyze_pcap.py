import sys
from scapy.all import IP, TCP, UDP
from scapy.utils import PcapReader

def analyze_pcap(filename):
    print(f"[*] Starting analysis for: {filename}...")
    try:
        # استخدام PcapReader لضمان عدم استهلاك الذاكرة (Streaming)
        with PcapReader(filename) as reader:
            for packet in reader:
                # التأكد من وجود طبقة IP لتجنب أخطاء الـ Indexing
                if not packet.haslayer(IP):
                    continue

                if packet.haslayer(TCP) or packet.haslayer(UDP):
                    # استخراج الـ Payload
                    payload = packet[TCP].payload if packet.haslayer(TCP) else packet[UDP].payload

                    # التأكد إن الـ Payload مش فاضي وفيه داتا فعلية
                    if payload and bytes(payload):
                        raw_data = bytes(payload)
                        src_ip = packet[IP].src
                        dst_ip = packet[IP].dst

                        print(f"[+] {src_ip} -> {dst_ip}")
                        # طباعة أول 100 حرف فقط من الـ Hex لتنظيف الشاشة
                        print(f"    Hex: {raw_data.hex()[:100]}...") 

                        try:
                            # محاولة فك التشفير كنص، وتجاهل الأخطاء
                            text_payload = raw_data.decode("utf-8", errors="ignore")
                            # فلترة الحروف غير القابلة للطباعة
                            clean_text = ''.join(filter(lambda x: x.isprintable(), text_payload))
                            
                            if clean_text.strip():
                                 print(f"    Text: {clean_text[:100]}...")
                        except Exception:
                            pass
                        print("-" * 50)
                        
    except FileNotFoundError:
        print(f"[!] Error: File '{filename}' not found.")
    except Exception as e:
        print(f"[!] An error occurred: {e}")

if __name__ == "__main__":
    # افتراضي بياخد الملف ده، أو بياخد المسار اللي بتكتبه في التيرمينال
    target = "pcap/target_file.pcap"
    if len(sys.argv) > 1:
        target = sys.argv[1]
        
    analyze_pcap(target)