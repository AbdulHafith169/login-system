username =input("Enter your Username: ")
password =input("Enter your Password: ")
print(username, repr(username))
print(password, repr(password))
    
a = {"user name":"abdulhafith", "password":"P@ssw0rd"}

b = {"user name":username, "password":password}

if a==b:
    print("login successful")
else:
    print("login failed")

