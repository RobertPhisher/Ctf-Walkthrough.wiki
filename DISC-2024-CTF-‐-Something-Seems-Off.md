The first category was Trivia which did not need to be included.

# Discovery

Question 1.     

![image](https://github.com/user-attachments/assets/f13fb046-bc8d-438f-98d6-db450e914ca6)


Since I am working with network traffic and dealing with a pcap file I opened Wireshark to analyze. 

To start, I searched for traffic with the ICMP protocol as it is common to see during a port scan

![image](https://github.com/user-attachments/assets/068e2ed4-ef4e-48fe-aac7-e68e8025c0a1)

I found a lot of requests from a SOURCE: 78.107.239.25 to DESTINATION: 10.123.251.158. All requests target a different port which is typical in a port scan. 

![image](https://github.com/user-attachments/assets/013ed79b-33b1-4cd7-8b5a-4c745b245160)

Next, I searched for DHCP request to try and find a hostname with no results. Another method to find hostnames from mac and windows os is with **NBNS**.

<img width="959" alt="image" src="https://github.com/user-attachments/assets/edfef41f-b977-418c-9fa4-e65b15ca5fe1">

I was able to find a hostname from the Name query response packet. 

flag: `MF2GH5JH-LT`


## Learning

I read several articles from Unit 42 paloalto network to learn wireshark best practices and useful filter expressions. 

`(http.request or tls.handshake.type eq 1) and !(ssdp)`

This filter looks for HTTP traffic (80) like GET and POST and the start of the tls handshake (443). It does not look for the Simple Service Discovery Protocol (ssdp) because it is for plug and play devices on the LAN.

`(http.request or tls.handshake.type eq 1 or (tcp.flags.syn eq 1 and tcp.flags.ack eq 0) or dns) and !(ssdp)`
This command is similar but gives more information on non-web traffic like potential port scanning such as SYN packets sent without the ACK. 

<img width="936" alt="image" src="https://github.com/user-attachments/assets/16f65810-1ea3-4eb1-a243-7cb22b757cab">

While following the examples in the articles I found an easy pattern with RATs and FTP traffic with malware making unusual connections while most go to 443. This is found using the Basic+Dns filter. 

I learned that when malware uses command and control servers you can identify them by looking for multiple unusual requests to odd domains or IPs. 


## Resources: 
https://unit42.paloaltonetworks.com/unit42-customizing-wireshark-changing-column-display/
https://unit42.paloaltonetworks.com/using-wireshark-display-filter-expressions/
https://unit42.paloaltonetworks.com/using-wireshark-identifying-hosts-and-users/

