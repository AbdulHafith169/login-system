



import smtplib


class SOCLevel1:
    def __init__(self, log_file):
        self.log_file = log_file
        self.event_types = {}
        self.ip_addresses = {}
        self.message = {}
        self.statistics = {}
        self.report = ""
        self.brute_force_ip_addresses = {}
        self.suspicious_ip_addresses = {}
        self.ransomeware_ip_addresses = {}
        self.trojan_ip_addresses = {}
        self.clean_ip_addresses = {}



    def log_handler(self):
        with open(self.log_file, "r") as file:
            log = file.read().splitlines()
            log_handler = {}
            for i in range(len(log)):
                log_handler[i] = log[i].split("|")
        self.logs = log_handler

    def log_classification(self):
        for i in range(len(self.logs)):
            self.event_types[self.logs[i][0]] = self.event_types.get(self.logs[i][0], 0) + 1
            self.ip_addresses[self.logs[i][1]] = self.ip_addresses.get(self.logs[i][1], 0) + 1
            self.message[self.logs[i][2]] = self.message.get(self.logs[i][2], 0) + 1
        self.statistics["ip_addresses"] = self.ip_addresses
        for ip, count in self.ip_addresses.items():
           
           
            if count >= 3 and count < 5:  # Assuming 3-5 attempts from the same IP is suspicious
                for i in range(len(self.logs)):
                    if self.logs[i][1] == ip and self.logs[i][0] == "FAILED_LOGIN":
                        self.suspicious_ip_addresses[ip] = self.suspicious_ip_addresses.get(ip, 0) + 1
           
           
            elif count >= 5:  # Assuming more than 5 attempts from the same IP is a brute-force attack
                for i in range(len(self.logs)):
                    if self.logs[i][1] == ip and self.logs[i][0] == "FAILED_LOGIN":
                        self.brute_force_ip_addresses[ip] = self.brute_force_ip_addresses.get(ip, 0) + 1
           
           
            else:
                self.clean_ip_addresses = {ip: count for ip, count in self.ip_addresses.items() if count < 3} 
       
       
        for event in self.event_types:
            if event == "MALWARE":
               for i in range(len(self.logs)):
                    if self.logs[i][0] == event and self.logs[i][2] == "Ransomware activity detected":
                       ransomeware_ip = self.logs[i][1]
                       self.ransomeware_ip_addresses[ransomeware_ip] = self.ransomeware_ip_addresses.get(ransomeware_ip, 0) + 1
                    elif self.logs[i][0] == event and self.logs[i][2] == "Trojan detected on host":
                       trojan_ip = self.logs[i][1]
                       self.trojan_ip_addresses[trojan_ip] = self.trojan_ip_addresses.get(trojan_ip, 0) + 1
                       

        self.statistics_brute_force_ip_addresses = self.brute_force_ip_addresses
        self.statistics_suspicious_ip_addresses = self.suspicious_ip_addresses
        self.statistics_ransomeware_ip_addresses = self.ransomeware_ip_addresses
        self.statistics_trojan_ip_addresses = self.trojan_ip_addresses
        self.statistics_clean_ip_addresses = self.clean_ip_addresses
        return self.event_types, self.ip_addresses, self.message, self.statistics_brute_force_ip_addresses, self.statistics_suspicious_ip_addresses, self.statistics_ransomeware_ip_addresses, self.statistics_trojan_ip_addresses, self.statistics_clean_ip_addresses
        
            
            
    def generate_report(self):
        self.report += "SOC Level 1 Analyst Report\n"
        self.report += "=========================\n\n"
        self.report += f"Total Unique IP Addresses: {len(self.brute_force_ip_addresses) + len(self.suspicious_ip_addresses) + len(self.ransomeware_ip_addresses) + len(self.trojan_ip_addresses) + len(self.clean_ip_addresses)}\n"
        self.report += f"Brute-force Attack IP Addresses: {self.statistics_brute_force_ip_addresses}\n"
        self.report += f"Suspicious IP Addresses: {self.statistics_suspicious_ip_addresses}\n"
        self.report += f"Ransomware Activity IP Addresses: {self.statistics_ransomeware_ip_addresses}\n"
        self.report += f"Trojan Activity IP Addresses: {self.statistics_trojan_ip_addresses}\n"
        self.report += f"Clean IP Addresses: {len(self.statistics_clean_ip_addresses)}\n"
        return self.report
             
    
# Example usage
soc_analyst = SOCLevel1( input("Enter the path to the log file make sure it's contain '\\\\' not '\\': ") )
soc_analyst.log_handler()
soc_analyst.log_classification()
print(soc_analyst.generate_report())