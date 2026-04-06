import msvcrt



class KeyListener:
    def __init__(self):
        self.alphabet_counter = 0
        self.special_counter = 0
        self.number_counter = 0
        self.buffer = []

    def get_key(self):
        if msvcrt.kbhit():
            key = msvcrt.getch()
            if key == b'\r':  # Enter key
                # print("\nEnter key pressed, exiting...")      
                return "EXIT"
            if key == b'\b':  # Backspace key
                if self.buffer:  # only delete if buffer not empty
                    self.delete_wrong_keys()
                return None

            else:
                try:
                    chararacter = key.decode('utf-8')
                    self.buffer.append(chararacter)
                    return chararacter

                except UnicodeDecodeError:
                    print("\nKeyboard interrupt pressed, exiting...")
                    return f"special key with code {ord(key)} pressed, exiting..."
            if  not (key.isalnum() or key.isspace()):
                print(f"\nSpecial key '{chararacter}', ignoring...")
            else:
                return key
    def classify_key(self, key):
        if key is not None:
            if key.isalpha():
                self.alphabet_counter += 1
            elif key.isdigit():
                self.number_counter += 1                
            else:
                self.special_counter += 1
        # return f"Alphabets: {self.alphabet_counter}, Numbers: {self.number_counter}, Special Characters: {self.special_counter}"
    def summary(self):
        return f"\nSummary:\nAlphabets: {self.alphabet_counter}\nNumbers: {self.number_counter}\nSpecial Characters: {self.special_counter}"
    def delete_wrong_keys(self):
        self.buffer.pop()
        print('\b \b', end='', flush=True)  # erase from console
        return None


            
key_listener = KeyListener()
while True:
    key = key_listener.get_key()
    key_listener.classify_key(key)
    if key == "EXIT":
        break
    if key_listener.special_counter >= 3 and key_listener.special_counter < 5:
        print("suspicious activity detected: multiple special keys pressed" , end='\r', flush=True)
    elif key_listener.special_counter >= 5:
        print("potential security threat detected: excessive special key presses" , end='\r', flush=True)
        break
    elif key is not None and (key.isalnum() or key.isspace()):      
        print(key, end='', flush=True)
        # print(f"\n{classifyed}" , end='\r', flush=True)
    elif key is not None and not (key.isalnum() or key.isspace()):
        print(f"\nSpecial key with code {ord(key)} pressed, ignoring.." , end='\r', flush=True)

print(key_listener.summary())







