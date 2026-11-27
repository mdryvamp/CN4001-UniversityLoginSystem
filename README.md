# CN4001-UniversityLoginSystem-Milestone2
University of East London CN4001 Project Milestone2
# Secured Login System for University Use

## Project Overview

The **Secured Login System for University Use** project is a Java-based software program that will aid a university Professor in handling student records in a more effective way.

This program tries to automate the process of using manual paper based record management and makes it possible for the students to be able to register and access their record whereas the professor has control of student's accounts and records.

## Users and Roles

This program has two types of users which are:

### 1. The Professor
The professor has administrative privileges where she can:
- See the number of waiting student account registrations.
- Approve and reject registration of new students by checking their ID with the university manually.
- See, search for, update and delete records of the students.
- See the number of registered students.
- Handle her account information.

### 2. The Student
The student has limited privileges and can:
- Register for an account as a student.
- Log into the system after registration.
- Access his/her personal information only.

## Important Features

- Secured login system.
- Registration for students where his/her account would be approved by the professor.
- Verification of data entered as well as protection from invalid data.
- Preventing duplication of student ID.
- Password confirmation during registration.
- Only 3 login attempt then lock-out the account for 15 mins.
- Separate menu for each user type.
- Managing student records.

## Security

The program tries to improve account security using:
- **Hashing passwords:** The program uses PBKDF2 algorithm in protecting passwords.
- **Using different salts per accounts:** The salt used to hash the passwords is unique in each account.
- **Account locking:** Any account will get locked after 3 failed login attempts for 15 minutes.
- **Validation of the user input before executing any action**
- **Limitation in account access:** The students are only able to see his/her data whereas the professor has administrative access.

## Technologies Used

- Java
- Scanner for taking input from the keyboard.
- Arrays for managing the record.
- File Handling.
- PBKDF2 for Hashing password.
- SecureRandom for Generating unique salts.

## Project Requirements

The program contains the following programming concepts in Java:

- Variables and Data Types
- Getting Keyboard Input
- Validating inputs
- Recursion
- Arrays
- File Handling
- Using If/Else & Switch statement
- Using loops.
- Method definition and

## Execution of Program

1. Install Java JDK to your system.
2. Either download the repository or clone it from GitHub.
3. Launch the project on your Java IDE.
4. Compile and run the Main Java Program file.

## Overview of Project

The following project is created to fulfil the requirements of the subject **CN4001 Software Development. The objective of this project is to implement Java programming skills while implementing basics of security in the university student database management system.**

---
**Course**: CN4001 – Software Development  
**Project**: Secured Login System for University Purpose
