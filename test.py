



import shlex


class SOC_Level_1_Log_Analysis_Engine:

    def __init__(self, file_path):
        self.file_path=file_path
        self.constraint_structure={}
        self.parsed_log = {}
        self.potential_brute_force_ip_addresses = []
        self.suspicious_endpoint_access={}
        self.attack_pattern_detection={}
    def log_parseeer(self):
        with open(self.file_path, "r") as log_file:
            lines = log_file.read().splitlines()
            line_counter = 0
            for i, line in enumerate(lines):
                self.parsed_log[i] = shlex.split(line)
                if len(self.parsed_log[i]) >= 5 and self.parsed_log[i][0][0].isdigit():  # Ensure there are enough elements to unpack
                    self.constraint_structure[line_counter] = {"ip": self.parsed_log[i][0],
                                                    "timestamp": self.parsed_log[i][3],
                                                    "method&url": self.parsed_log[i][4],                                                    
                                                    "status": self.parsed_log[i][5]}
                    line_counter += 1
            
        return f"self.parsed_log: {self.parsed_log}\n ################################################################ \nconstraint_structure: {self.constraint_structure}"

    def detection_engine(self):
        for key, index in enumerate(self.constraint_structure):
            if self.constraint_structure[key]["status"] == "401":
                self.potential_brute_force_ip_addresses.append(self.constraint_structure[key]["ip"])
        
        i = 0
        j = 0
        increment = 0
        for key, value1 in enumerate(self.constraint_structure):
            self.methodandurl = self.constraint_structure[key]["method&url"]
            self.methodandurl_split = self.methodandurl.split("/")
            if self.methodandurl_split[1] == "admin" or self.methodandurl_split[1] == "admin HTTP" or self.methodandurl_split[1] == "login HTTP":
                self.suspicious_endpoint_access[i]={self.constraint_structure[key]["ip"]: self.methodandurl_split[1]}
                i += 1
        for key1, value11 in enumerate(self.constraint_structure):
            self.methodandurl = self.constraint_structure[key1]["method&url"]
            self.methodandurl_split = self.methodandurl.lower().split("/")
            if self.methodandurl_split.count("..") >0:
                self.attack_pattern_detection[i]={self.constraint_structure[key1]["ip"]: "Path Traversal ../"}

                j += 1
            if self.methodandurl_split.count("passwd") > 0:
                self.attack_pattern_detection[i]={self.constraint_structure[key1]["ip"]: "Sensitive File Access"}
                increment += 1

            if self.methodandurl_split.count("cmd") > 0 or self.methodandurl_split.count("exec") > 0:
                self.attack_pattern_detection[i]={self.constraint_structure[key1]["ip"]: "Command injection Attempt"}
                increment += 1

        
        



        return f"\npotential_brute_force_ip_addresses: {self.potential_brute_force_ip_addresses}\n ################################################################ \nsuspicious_endpoint_access: {self.suspicious_endpoint_access}\n ####################################################################### \nattack pattern detection {self.attack_pattern_detection}\n"

        

    def statistics_engine(self):
        #TODO: Implement statistics generation logic
        pass

    def classify_severity(self):
        #TODO: Implement severity classification logic
        pass

    def generate_actionable_report(self):
        #TODO: Implement actionable report generation logic
        pass

file_path = input("Enter File Path: ")

log_analysis_engine = SOC_Level_1_Log_Analysis_Engine(file_path)
print(log_analysis_engine.log_parseeer())
print(log_analysis_engine.detection_engine())
print(type(log_analysis_engine))

