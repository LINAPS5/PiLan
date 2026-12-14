# Pi LAN

DHCPv4 สำหรับต่อ PC กับ Raspberry Pi ผ่าน Ethernet โดยตรง มี GUI ภาษาไทยบน Windows และ CLI บน Linux ทั้งสองรุ่นใช้ C# ร่วมกันในโฟลเดอร์ Shared

## เปิดใช้งาน

ไฟล์รุ่นพร้อมใช้บรรจุ runtime มาแล้ว อ่าน [Windows](START-WINDOWS.txt) หรือ [Linux](START-LINUX.txt) เลือกรุ่นตามเครื่องที่ทำหน้าที่แจก IP บน Pi เพียงตั้งค่า Ethernet ให้รับ IP อัตโนมัติ

ใช้เฉพาะสายตรงหรือสวิตช์ที่แยกจากเครือข่ายหลักและไม่มี DHCP อื่น โปรแกรมตรวจพอร์ตจริง สถานะสาย Gateway ที่อยู่ที่ได้จาก DHCP และวง IP ของอะแดปเตอร์อื่น แต่ไม่สามารถพิสูจน์ได้ว่าสายนี้ไม่มี DHCP เครื่องอื่น ควรตรวจสอบก่อนยืนยันเสมอ

เมื่อไม่มี IPv4 ที่ใช้งานได้ โปรแกรมเลือกหนึ่งวงที่ไม่ซ้ำจาก 192.168.77.1, 192.168.88.1, 172.27.71.1 หรือ 10.73.82.1 โดยใช้ /24 โปรแกรมคง IP คงที่แบบส่วนตัว /24 เดิมถ้ามี จะหยุดเมื่อพบการถอดสายหรือ IP เปลี่ยน

## สถานะในบันทึก

| สถานะ | ความหมาย |
| --- | --- |
| DISCOVER | ได้รับคำขอหา DHCP Server |
| OFFER | เสนอ IP และกันไว้ไม่เกิน 60 วินาที |
| REQUEST | ลูกค้าขอใช้หรือต่ออายุ IP |
| ACK | เซิร์ฟเวอร์ส่งคำยืนยันแล้วและแสดงรายการที่ยังไม่หมดอายุ |
| NAK | ปฏิเสธคำขอที่ไม่ตรงกับรายการเดิมหรือข้อเสนอ |
| DECLINE | ลูกค้าแจ้งว่า IP ซ้ำ พัก IP นี้ในหน่วยความจำ 10 นาที |
| RELEASE / EXPIRE | คืน IP หรือหมดอายุการเช่า |

ระบุอุปกรณ์จาก MAC ของ Ethernet ตามลักษณะการใช้งานสายตรง ใช้ hostname จาก DHCP option 12 ถ้ามี การแสดง ACK บอกว่าส่งคำยืนยันออกไปแล้ว การยืนยันว่าปลายทางรับจริงให้ดู IP บน Pi ด้วย `ip -4 address` หรือทดสอบ SSH เมื่อเปิดใช้บริการแล้ว

## โครงสร้าง

- `Shared/Protocol.cs` แยกแพ็กเก็ต Ethernet DHCPv4 และประกอบคำตอบโดยส่ง client identifier กลับให้ผู้ขอ
- `Shared/Leases.cs` จัดสรร ป้องกัน IP ซ้ำ ต่ออายุ คืน IP และบันทึก JSON ผ่านไฟล์ชั่วคราว
- `Shared/Plan.cs`, `Shared/Server.cs` ตรวจวง IP และประมวลผลคำขอตามลำดับ
- `PiLan/` ใช้ WPF บน .NET 10 และ Winsock IP_IFLIST, IP_PKTINFO, WSASendMsg มีการจัดการกฎ Windows Firewall เฉพาะโปรแกรมและพอร์ตขณะรัน
- `Linux/` ใช้ .NET 8 กับ iproute2 และ SO_BINDTODEVICE เพื่อผูกซ็อกเก็ตกับอินเทอร์เฟซที่เลือก
- `Tests/` ทดสอบตรรกะร่วม การอ่านข้อมูลพอร์ต Linux จากตัวอย่าง JSON และ UDP loopback บน Windows โดยไม่ใช้พอร์ต 67/68

## สร้างจากซอร์ส

ต้องใช้ .NET SDK เฉพาะเมื่อแก้โค้ดหรือคอมไพล์ใหม่ เปิด PiLan.slnx ใน Visual Studio ที่รองรับ .NET 10 หรือติดตั้ง SDK พร้อม targeting packs ของโครงการที่ต้องการสร้าง คำสั่ง publish อาจต้องดาวน์โหลด runtime pack จาก NuGet

### Windows x64

```powershell
dotnet run --project Tests/Tests.csproj -c Release
dotnet publish PiLan/PiLan.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
```

### Linux

```sh
dotnet publish Linux/Linux.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=true
```

เปลี่ยน linux-x64 เป็น linux-arm64 หรือ linux-arm สำหรับ ARM ไฟล์ชื่อ PiLan ในโฟลเดอร์ publish รันได้โดยตรงหลังตั้งสิทธิ์ executable ส่วน Linux/PiLan ในซอร์สเป็น shell script สำหรับจัดชุดหลายสถาปัตยกรรม โดยชี้ไปยัง bin/PiLan-x64, bin/PiLan-arm64 และ bin/PiLan-arm

## ขอบเขตการใช้งาน

รองรับ DHCPv4 ในวงส่วนตัว /24 ที่ใช้เฉพาะกิจ ไม่รองรับ DHCP relay, IPv6, NAT หรือ Internet Connection Sharing และไม่มีการสแกน ARP ก่อนแจก จึงควรหลีกเลี่ยงอุปกรณ์ที่ตั้ง IP คงที่ในช่วงแจก ถ้าต้องการกำหนดผู้รับให้กรอก MAC ก่อนเริ่ม

บันทึก lease ในเครื่องตามอะแดปเตอร์และวง IP ไม่ส่งข้อมูลไปบริการภายนอก หากบังคับจบโปรแกรม การลบ IP ชั่วคราวและกฎ Windows Firewall อาจทำงานไม่ครบ ให้ตรวจสอบก่อนนำพอร์ตไปใช้งานอื่น

## เอกสารอ้างอิง

- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html) และ [RFC 6842](https://www.rfc-editor.org/rfc/rfc6842.html)
- [Windows IP socket options](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)
- [IN_PKTINFO](https://learn.microsoft.com/en-us/windows/win32/api/ws2ipdef/ns-ws2ipdef-in_pktinfo) และ [AddIPAddress](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-addipaddress)
