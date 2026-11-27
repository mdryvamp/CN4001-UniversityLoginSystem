import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Scanner;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * CN4001 Milestone 2 - Secured Login System for University Use
 * Data is stored in ./data folder.
 * Passwords are stored as PBKDF2-HMAC-SHA256 hashes.
 */
public class UniversityLoginSystem {


    private static final Scanner INPUT = new Scanner(System.in);
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int MAX_STUDENTS = 500;
    private static final int MAX_LOGIN_ATTEMPTS = 3;
    private static final long LOCK_DURATION_MILLIS = 15L * 60L * 1000L;

    private static final int PBKDF2_ITERATIONS = 600000;
    private static final int HASH_LENGTH_BITS = 256;
    private static final int SALT_LENGTH_BYTES = 16;

    private static final String DATA_FOLDER = "data";
    private static final String STUDENTS_FILE = DATA_FOLDER + File.separator + "students.txt";
    private static final String PROFESSOR_FILE = DATA_FOLDER + File.separator + "professor.txt";


    //Student arrays


    // Each student uses the same index in all arrays.
    private static final String[] studentIDs = new String[MAX_STUDENTS];
    private static final String[] studentPasswordData = new String[MAX_STUDENTS];
    private static final String[] studentStatus = new String[MAX_STUDENTS];
    private static final String[] studentNames = new String[MAX_STUDENTS];
    private static final String[] studentProgress = new String[MAX_STUDENTS];
    private static final long[] studentLockUntil = new long[MAX_STUDENTS];
    private static int studentCount = 0;

    //Professor account
    private static String professorID;
    private static String professorEmail;
    private static String professorPasswordData;
    private static long professorLockUntil = 0L;

    private static boolean storageReady = true;

    public static void main(String[] args) {
        System.out.println("===============================================");
        System.out.println("       SECURED UNIVERSITY LOGIN SYSTEM");
        System.out.println("===============================================");

        if (!prepareStorage()) {
            System.out.println("The application could not access its data files.");
            System.out.println("Please check the data folder and restart the program.");
            INPUT.close();
            return;
        }

        loadStudentData();
        if (!storageReady) {
            System.out.println("Student data could not be loaded safely. The program will close.");
            INPUT.close();
            return;
        }

        loadOrCreateProfessorAccount();
        if (!storageReady) {
            System.out.println("Professor account data could not be loaded safely. The program will close.");
            INPUT.close();
            return;
        }

        mainMenu();
        INPUT.close();
        System.out.println("Thank you for using the system.");
    }


    //Application menus


    private static void mainMenu() {
        boolean running = true;

        while (running) {
            System.out.println("\n--------------- MAIN MENU ---------------");
            System.out.println("1. Student");
            System.out.println("2. Professor");
            System.out.println("0. Exit");
            int choice = readMenuChoice("Choose an option: ", 0, 2);

            switch (choice) {
                case 1:
                    studentEntryMenu();
                    break;
                case 2:
                    professorLogin();
                    break;
                case 0:
                    running = false;
                    break;
                default:
                    System.out.println("Invalid option. Please try again.");
            }
        }
    }

    private static void studentEntryMenu() {
        boolean inMenu = true;

        while (inMenu) {
            System.out.println("\n------------- STUDENT MENU -------------");
            System.out.println("1. First Time Registration");
            System.out.println("2. Existing User Login");
            System.out.println("0. Back to Main Menu");
            int choice = readMenuChoice("Choose an option: ", 0, 2);

            switch (choice) {
                case 1:
                    registerStudent();
                    break;
                case 2:
                    studentLogin();
                    break;
                case 0:
                    inMenu = false;
                    break;
                default:
                    System.out.println("Invalid option. Please try again.");
            }
        }
    }

    private static void professorMenu() {
        boolean loggedIn = true;

        while (loggedIn) {
            System.out.println("\n------------- PROFESSOR MENU -------------");
            System.out.println("1. View Students Waiting for Approval");
            System.out.println("2. Accept a Student");
            System.out.println("3. View All Accepted Student Records");
            System.out.println("4. Search for a Student by ID");
            System.out.println("5. Add / Update Student Information");
            System.out.println("6. Delete a Student Record");
            System.out.println("7. View Total Registered Students");
            System.out.println("8. Change Professor Account Details");
            System.out.println("0. Logout");
            int choice = readMenuChoice("Choose an option: ", 0, 8);

            switch (choice) {
                case 1:
                    viewPendingStudents();
                    break;
                case 2:
                    acceptStudent();
                    break;
                case 3:
                    viewAcceptedStudents();
                    break;
                case 4:
                    searchStudent();
                    break;
                case 5:
                    addOrUpdateStudentInformation();
                    break;
                case 6:
                    deleteStudent();
                    break;
                case 7:
                    viewStudentCounts();
                    break;
                case 8:
                    changeProfessorAccountDetails();
                    break;
                case 0:
                    loggedIn = false;
                    break;
                default:
                    System.out.println("Invalid option. Please try again.");
            }
        }
    }

    private static void studentPersonalMenu(int studentIndex) {
        boolean loggedIn = true;

        while (loggedIn) {
            System.out.println("\n------------- STUDENT ACCOUNT -------------");
            System.out.println("1. View My Personal Information and Progress");
            System.out.println("0. Logout");
            int choice = readMenuChoice("Choose an option: ", 0, 1);

            switch (choice) {
                case 1:
                    showStudentDetails(studentIndex);
                    break;
                case 0:
                    loggedIn = false;
                    break;
                default:
                    System.out.println("Invalid option. Please try again.");
            }
        }
    }


    //Student registration


    private static void registerStudent() {
        if (studentCount >= MAX_STUDENTS) {
            System.out.println("The system cannot accept more student accounts at the moment.");
            return;
        }

        System.out.println("\n---------- FIRST TIME REGISTRATION ----------");
        String id;

        while (true) {
            id = readText("Enter your 14-digit Student ID: ");

            if (!isValidStudentID(id)) {
                System.out.println("Invalid Student ID. It must contain exactly 14 digits (numbers only).");
                System.out.println("Please try again.");
                continue;
            }

            if (findStudentIndex(id) != -1) {
                System.out.println("This Student ID is already used. Please enter your own unused ID.");
                continue;
            }
            break;
        }

        String password;
        while (true) {
            password = readText("Create Password: ");
            if (!isValidPassword(password)) {
                printPasswordRequirements();
                System.out.println("Please create your password again.");
                continue;
            }

            String confirmation = readText("Confirm Password: ");
            if (!password.equals(confirmation)) {
                System.out.println("Passwords do not match. Please confirm your password again.");
                continue;
            }
            break;
        }

        String passwordData = createPasswordData(password);
        if (passwordData == null) {
            System.out.println("The account could not be created because password protection is unavailable.");
            return;
        }

        studentIDs[studentCount] = id;
        studentPasswordData[studentCount] = passwordData;
        studentStatus[studentCount] = "PENDING";
        studentNames[studentCount] = "";
        studentProgress[studentCount] = "";
        studentLockUntil[studentCount] = 0L;
        studentCount++;

        if (saveStudentData()) {
            System.out.println("Registration request submitted successfully.");
            System.out.println("Your account is waiting for the Professor's manual approval.");
        } else {
            studentCount--;
            clearStudentArrayPosition(studentCount);
            System.out.println("The registration request could not be saved.");
            System.out.println("Please check the application data folder or contact the Professor.");
        }
    }


    //Student login


    private static void studentLogin() {
        System.out.println("\n---------- EXISTING STUDENT LOGIN ----------");


        int idAttempts = 0;
        int index = -1;
        while (index == -1 && idAttempts < MAX_LOGIN_ATTEMPTS) {
            String id = readText("Enter Student ID: ");
            index = findStudentIndex(id);

            if (index == -1) {
                idAttempts++;
                System.out.println("Student ID not found in the system.");
                if (idAttempts < MAX_LOGIN_ATTEMPTS) {
                    printAttemptsRemaining(idAttempts);
                }
            }
        }

        if (index == -1) {
            System.out.println("Maximum Student ID attempts reached. Returning to the Student menu.");
            return;
        }

        if ("PENDING".equals(studentStatus[index])) {
            System.out.println("Your registration is still waiting for Professor approval.");
            return;
        }


        if (isStudentLocked(index)) {
            printLockMessage(studentLockUntil[index]);
            return;
        }

        int failedAttempts = 0;
        while (failedAttempts < MAX_LOGIN_ATTEMPTS) {
            String password = readText("Enter Password: ");
            if (verifyPassword(password, studentPasswordData[index])) {
                studentLockUntil[index] = 0L;
                if (!saveStudentData()) {
                    System.out.println("Login succeeded, but the account status could not be saved.");
                }
                System.out.println("Login successful. Welcome.");
                studentPersonalMenu(index);
                return;
            }

            failedAttempts++;
            System.out.println("Incorrect password. Please try again.");
            if (failedAttempts >= MAX_LOGIN_ATTEMPTS) {
                studentLockUntil[index] = System.currentTimeMillis() + LOCK_DURATION_MILLIS;
                if (!saveStudentData()) {
                    System.out.println("Warning: the lockout could not be saved to the data file.");
                }
                System.out.println("You have exceeded the maximum of 3 password attempts.");
                System.out.println("This student account is temporarily locked for 15 minutes.");
                printLockMessage(studentLockUntil[index]);
                return;
            }
            printAttemptsRemaining(failedAttempts);
        }
    }


    //Professor login


    private static void professorLogin() {
        System.out.println("\n---------- PROFESSOR LOGIN ----------");

        if (isProfessorLocked()) {
            printLockMessage(professorLockUntil);
            return;
        }

        int failedAttempts = 0;
        while (failedAttempts < MAX_LOGIN_ATTEMPTS) {
            String enteredID = readText("Enter Professor ID: ");
            if (!enteredID.equals(professorID)) {
                failedAttempts++;
                System.out.println("Professor ID not found.");
                if (failedAttempts >= MAX_LOGIN_ATTEMPTS) {
                    lockProfessorAccount();
                    return;
                }
                printAttemptsRemaining(failedAttempts);
                continue;
            }

            String enteredEmail = readText("Enter Professor Email: ").trim();
            if (!enteredEmail.equalsIgnoreCase(professorEmail)) {
                failedAttempts++;
                System.out.println("Professor email not found.");
                if (failedAttempts >= MAX_LOGIN_ATTEMPTS) {
                    lockProfessorAccount();
                    return;
                }
                printAttemptsRemaining(failedAttempts);
                continue;
            }

            String password = readText("Enter Professor Password: ");
            if (verifyPassword(password, professorPasswordData)) {
                professorLockUntil = 0L;
                saveProfessorData();
                System.out.println("Login successful. Welcome, Professor.");
                professorMenu();
                return;
            }

            failedAttempts++;
            System.out.println("Incorrect Professor Password. Please try again.");
            if (failedAttempts >= MAX_LOGIN_ATTEMPTS) {
                lockProfessorAccount();
                return;
            }
            printAttemptsRemaining(failedAttempts);
        }
    }

    private static void lockProfessorAccount() {
        professorLockUntil = System.currentTimeMillis() + LOCK_DURATION_MILLIS;
        saveProfessorData();
        System.out.println("You have exceeded the maximum of 3 attempts.");
        System.out.println("The Professor account is temporarily locked for 15 minutes.");
    }


    //Professor features


    private static void viewPendingStudents() {
        System.out.println("\n---------- STUDENTS WAITING FOR APPROVAL ----------");
        int pendingCount = 0;

        for (int i = 0; i < studentCount; i++) {
            if ("PENDING".equals(studentStatus[i])) {
                pendingCount++;
                System.out.println((pendingCount) + ". Student ID: " + studentIDs[i]);
            }
        }

        if (pendingCount == 0) {
            System.out.println("There are no student registration requests waiting for approval.");
        } else {
            System.out.println("Total pending requests: " + pendingCount);
            System.out.println("Check each ID manually on the University portal before accepting.");
        }
    }

    private static void acceptStudent() {
        System.out.println("\n---------- ACCEPT STUDENT ----------");
        viewPendingStudents();

        if (countStudentsByStatus("PENDING") == 0) {
            return;
        }

        String id = readText("Enter the Student ID you have manually verified: ");
        int index = findStudentIndex(id);

        if (index == -1 || !"PENDING".equals(studentStatus[index])) {
            System.out.println("No pending registration was found for that Student ID.");
            return;
        }

        String confirmation = readText("Have you verified this ID on the University portal? (Y/N): ").trim();
        if (!confirmation.equalsIgnoreCase("Y")) {
            System.out.println("The student was not accepted. The request remains pending.");
            return;
        }

        studentStatus[index] = "ACCEPTED";
        if (saveStudentData()) {
            System.out.println("Student accepted successfully. The student can now log in.");
        } else {
            studentStatus[index] = "PENDING";
            System.out.println("The change could not be saved. The student remains pending.");
        }
    }

    private static void viewAcceptedStudents() {
        System.out.println("\n---------- ACCEPTED STUDENT RECORDS ----------");
        int number = 0;

        for (int i = 0; i < studentCount; i++) {
            if ("ACCEPTED".equals(studentStatus[i])) {
                number++;
                System.out.println("\nStudent " + number);
                printStudentRecord(i);
            }
        }

        if (number == 0) {
            System.out.println("There are no accepted student records yet.");
        }
    }

    private static void searchStudent() {
        System.out.println("\n---------- SEARCH STUDENT ----------");
        String id = readText("Enter Student ID to search for: ");
        int index = findStudentIndex(id);

        if (index == -1 || !"ACCEPTED".equals(studentStatus[index])) {
            System.out.println("No accepted student record was found with that ID.");
            return;
        }

        printStudentRecord(index);
    }

    private static void addOrUpdateStudentInformation() {
        System.out.println("\n---------- ADD / UPDATE STUDENT INFORMATION ----------");
        String id = readText("Enter the accepted Student ID: ");
        int index = findStudentIndex(id);

        if (index == -1 || !"ACCEPTED".equals(studentStatus[index])) {
            System.out.println("No accepted student account was found with that ID.");
            return;
        }

        System.out.println("Press Enter without typing to keep the current value.");
        System.out.println("Current name: " + displayOrNotAdded(studentNames[index]));
        String newName = readText("Student name: ");
        if (!newName.trim().isEmpty()) {
            studentNames[index] = newName.trim();
        }

        System.out.println("Current progress: " + displayOrNotAdded(studentProgress[index]));
        String newProgress = readText("Educational progress / record: ");
        if (!newProgress.trim().isEmpty()) {
            studentProgress[index] = newProgress.trim();
        }

        if (saveStudentData()) {
            System.out.println("Student information saved successfully.");
        } else {
            System.out.println("The information changed in memory but could not be saved permanently.");
        }
    }

    private static void deleteStudent() {
        System.out.println("\n---------- DELETE STUDENT RECORD ----------");
        String id = readText("Enter Student ID to delete: ");
        int index = findStudentIndex(id);

        if (index == -1) {
            System.out.println("Student ID not found.");
            return;
        }

        String confirmation = readText("Are you sure you want to delete this student account and record? (Y/N): ").trim();
        if (!confirmation.equalsIgnoreCase("Y")) {
            System.out.println("Delete operation cancelled.");
            return;
        }

        for (int i = index; i < studentCount - 1; i++) {
            studentIDs[i] = studentIDs[i + 1];
            studentPasswordData[i] = studentPasswordData[i + 1];
            studentStatus[i] = studentStatus[i + 1];
            studentNames[i] = studentNames[i + 1];
            studentProgress[i] = studentProgress[i + 1];
            studentLockUntil[i] = studentLockUntil[i + 1];
        }

        studentCount--;
        clearStudentArrayPosition(studentCount);

        if (saveStudentData()) {
            System.out.println("Student account and record deleted successfully.");
        } else {
            System.out.println("The deletion could not be saved permanently. Please restart and check the data file.");
        }
    }

    private static void viewStudentCounts() {
        int accepted = countStudentsByStatus("ACCEPTED");
        int pending = countStudentsByStatus("PENDING");

        System.out.println("\n---------- STUDENT COUNTS ----------");
        System.out.println("Total accepted / registered students: " + accepted);
        System.out.println("Students waiting for approval: " + pending);
        System.out.println("Total student accounts: " + studentCount);
    }

    private static void changeProfessorAccountDetails() {
        System.out.println("\n---------- CHANGE PROFESSOR ACCOUNT DETAILS ----------");
        System.out.println("Only the authenticated Professor can change these details.");
        System.out.println("Press Enter without typing to keep the current value.");

        String newID = readText("New Professor ID (current: " + professorID + "): ");
        if (!newID.isEmpty()) {
            if (!isValidStudentID(newID)) {
                System.out.println("The ID must contain exactly 14 digits. No changes were saved.");
                return;
            }
        } else {
            newID = professorID;
        }

        String newEmail = readText("New Professor Email (current: " + professorEmail + "): ").trim();
        if (newEmail.isEmpty()) {
            newEmail = professorEmail;
        } else if (!isValidEmail(newEmail)) {
            System.out.println("Please enter a valid email address. No changes were saved.");
            return;
        }

        String newPasswordData = professorPasswordData;
        String changePassword = readText("Change Professor Password? (Y/N): ").trim();
        if (changePassword.equalsIgnoreCase("Y")) {
            while (true) {
                String newPassword = readText("Enter new Professor Password: ");
                if (!isValidPassword(newPassword)) {
                    printPasswordRequirements();
                    continue;
                }

                String confirm = readText("Confirm new Professor Password: ");
                if (!newPassword.equals(confirm)) {
                    System.out.println("Passwords do not match. Please try again.");
                    continue;
                }

                newPasswordData = createPasswordData(newPassword);
                if (newPasswordData == null) {
                    System.out.println("Password protection is unavailable. No changes were saved.");
                    return;
                }
                break;
            }
        }

        String oldID = professorID;
        String oldEmail = professorEmail;
        String oldPasswordData = professorPasswordData;

        professorID = newID;
        professorEmail = newEmail;
        professorPasswordData = newPasswordData;

        if (saveProfessorData()) {
            System.out.println("Professor account details updated successfully.");
        } else {
            professorID = oldID;
            professorEmail = oldEmail;
            professorPasswordData = oldPasswordData;
            System.out.println("The changes could not be saved. Previous details have been restored.");
        }
    }


    //Student display helpers


    private static void showStudentDetails(int index) {
        System.out.println("\n---------- MY PERSONAL INFORMATION ----------");
        System.out.println("Student ID: " + studentIDs[index]);
        System.out.println("Student Name: " + displayOrNotAdded(studentNames[index]));
        System.out.println("Educational Progress: " + displayOrNotAdded(studentProgress[index]));
    }

    private static void printStudentRecord(int index) {
        System.out.println("Student ID: " + studentIDs[index]);
        System.out.println("Status: " + studentStatus[index]);
        System.out.println("Student Name: " + displayOrNotAdded(studentNames[index]));
        System.out.println("Educational Progress: " + displayOrNotAdded(studentProgress[index]));
    }

    private static String displayOrNotAdded(String value) {
        if (value == null || value.isEmpty()) {
            return "Not added yet";
        }
        return value;
    }


    //Input validation


    private static int readMenuChoice(String prompt, int min, int max) {
        while (true) {
            String value = readText(prompt).trim();
            try {
                int choice = Integer.parseInt(value);
                if (choice >= min && choice <= max) {
                    return choice;
                }
            } catch (NumberFormatException exception) {
            }
            System.out.println("Invalid option. Enter a number from " + min + " to " + max + ".");
        }
    }

    private static String readText(String prompt) {
        System.out.print(prompt);
        return INPUT.nextLine();
    }

    private static boolean isValidStudentID(String id) {
        return id != null && id.length() == 14 && containsOnlyDigitsRecursive(id, 0);
    }



    private static boolean containsOnlyDigitsRecursive(String value, int index) {
        if (index == value.length()) {
            return true;
        }

        char character = value.charAt(index);
        if (character < '0' || character > '9') {
            return false;
        }

        return containsOnlyDigitsRecursive(value, index + 1);
    }

    private static boolean isValidPassword(String password) {
        if (password == null || password.length() < 8) {
            return false;
        }

        boolean hasUppercase = false;
        boolean hasNumber = false;
        boolean hasSpecialCharacter = false;

        for (int i = 0; i < password.length(); i++) {
            char character = password.charAt(i);
            if (character >= 'A' && character <= 'Z') {
                hasUppercase = true;
            } else if (character >= '0' && character <= '9') {
                hasNumber = true;
            } else if (!Character.isLetterOrDigit(character)) {
                hasSpecialCharacter = true;
            }
        }

        return hasUppercase && hasNumber && hasSpecialCharacter;
    }

    private static void printPasswordRequirements() {
        System.out.println("Password does not meet the required rules.");
        System.out.println("Your password must:");
        System.out.println("- Be at least 8 characters long.");
        System.out.println("- Contain at least 1 uppercase letter (A-Z).");
        System.out.println("- Contain at least 1 number (0-9).");
        System.out.println("- Contain at least 1 special character (for example: $, &, @, !).");
    }

    private static boolean isValidEmail(String email) {
        int atPosition = email.indexOf('@');
        int dotPosition = email.lastIndexOf('.');
        return atPosition > 0 && dotPosition > atPosition + 1 && dotPosition < email.length() - 1;
    }

    private static void printAttemptsRemaining(int failedAttempts) {
        int remaining = MAX_LOGIN_ATTEMPTS - failedAttempts;
        if (remaining > 0) {
            System.out.println("Attempts remaining: " + remaining);
        }
    }


    //Student array helpers


    private static int findStudentIndex(String id) {
        for (int i = 0; i < studentCount; i++) {
            if (studentIDs[i] != null && studentIDs[i].equals(id)) {
                return i;
            }
        }
        return -1;
    }

    private static int countStudentsByStatus(String status) {
        int count = 0;
        for (int i = 0; i < studentCount; i++) {
            if (status.equals(studentStatus[i])) {
                count++;
            }
        }
        return count;
    }

    private static void clearStudentArrayPosition(int index) {
        studentIDs[index] = null;
        studentPasswordData[index] = null;
        studentStatus[index] = null;
        studentNames[index] = null;
        studentProgress[index] = null;
        studentLockUntil[index] = 0L;
    }


    //Lockout helpers


    private static boolean isStudentLocked(int index) {
        if (studentLockUntil[index] <= System.currentTimeMillis()) {
            if (studentLockUntil[index] != 0L) {
                studentLockUntil[index] = 0L;
                saveStudentData();
            }
            return false;
        }
        return true;
    }

    private static boolean isProfessorLocked() {
        if (professorLockUntil <= System.currentTimeMillis()) {
            if (professorLockUntil != 0L) {
                professorLockUntil = 0L;
                saveProfessorData();
            }
            return false;
        }
        return true;
    }

    private static void printLockMessage(long lockUntil) {
        long remainingMillis = lockUntil - System.currentTimeMillis();
        long remainingSeconds = (remainingMillis + 999L) / 1000L;
        long minutes = remainingSeconds / 60L;
        long seconds = remainingSeconds % 60L;
        System.out.println("This account is temporarily locked.");
        System.out.println("Please try again in " + minutes + " minute(s) and " + seconds + " second(s).");
    }


    //PBKDF2 password protection


    private static String createPasswordData(String password) {
        byte[] salt = new byte[SALT_LENGTH_BYTES];
        RANDOM.nextBytes(salt);

        try {
            byte[] hash = calculatePBKDF2(password.toCharArray(), salt);
            return Base64.getEncoder().encodeToString(salt) + ":"
                    + Base64.getEncoder().encodeToString(hash);
        } catch (GeneralSecurityException exception) {
            return null;
        }
    }

    private static boolean verifyPassword(String password, String storedPasswordData) {
        if (storedPasswordData == null) {
            return false;
        }

        String[] parts = storedPasswordData.split(":", -1);
        if (parts.length != 2) {
            return false;
        }

        try {
            byte[] salt = Base64.getDecoder().decode(parts[0]);
            byte[] expectedHash = Base64.getDecoder().decode(parts[1]);
            byte[] enteredHash = calculatePBKDF2(password.toCharArray(), salt);
            return MessageDigest.isEqual(expectedHash, enteredHash);
        } catch (IllegalArgumentException exception) {
            return false;
        } catch (GeneralSecurityException exception) {
            return false;
        }
    }

    private static byte[] calculatePBKDF2(char[] password, byte[] salt)
            throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, HASH_LENGTH_BITS);
        try {
            SecretKeyFactory keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return keyFactory.generateSecret(keySpec).getEncoded();
        } finally {
            keySpec.clearPassword();
            for (int i = 0; i < password.length; i++) {
                password[i] = '\0';
            }
        }
    }


    //File handling


    private static boolean prepareStorage() {
        File folder = new File(DATA_FOLDER);
        if (!folder.exists() && !folder.mkdirs()) {
            return false;
        }
        return folder.isDirectory();
    }

    private static void loadOrCreateProfessorAccount() {
        File file = new File(PROFESSOR_FILE);

        if (!file.exists()) {
            professorID = "12345678911234";
            professorEmail = "professor@gmail.com";
            professorPasswordData = createPasswordData("Professor1!");
            professorLockUntil = 0L;

            if (professorPasswordData == null || !saveProfessorData()) {
                storageReady = false;
            }
            return;
        }

        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            String line = reader.readLine();
            if (line == null) {
                storageReady = false;
                return;
            }

            String[] fields = line.split("\\|", -1);
            if (fields.length != 4 || !isValidStudentID(fields[0])) {
                storageReady = false;
                return;
            }

            professorID = fields[0];
            professorEmail = decodeText(fields[1]);
            professorPasswordData = fields[2];
            professorLockUntil = Long.parseLong(fields[3]);

            if (professorEmail.isEmpty() || !isValidStoredPasswordData(professorPasswordData)) {
                storageReady = false;
            }
        } catch (IOException | IllegalArgumentException exception) {
            storageReady = false;
        }
    }

    private static void loadStudentData() {
        File file = new File(STUDENTS_FILE);
        if (!file.exists()) {
            return;
        }

        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.trim().isEmpty()) {
                    continue;
                }

                String[] fields = line.split("\\|", -1);
                if (fields.length != 7 || studentCount >= MAX_STUDENTS) {
                    continue;
                }

                if (!isValidStudentID(fields[0])) {
                    continue;
                }
                if (!"PENDING".equals(fields[1]) && !"ACCEPTED".equals(fields[1])) {
                    continue;
                }
                if (!isValidStoredPasswordData(fields[2])) {
                    continue;
                }

                String name = decodeText(fields[3]);
                String progress = decodeText(fields[4]);
                long lockUntil = Long.parseLong(fields[5]);
                String reservedField = fields[6];

                if (!reservedField.isEmpty()) {
                    continue;
                }

                if (findStudentIndex(fields[0]) != -1) {
                    continue;
                }

                studentIDs[studentCount] = fields[0];
                studentStatus[studentCount] = fields[1];
                studentPasswordData[studentCount] = fields[2];
                studentNames[studentCount] = name;
                studentProgress[studentCount] = progress;
                studentLockUntil[studentCount] = lockUntil;
                studentCount++;
            }
        } catch (IOException | IllegalArgumentException exception) {
            storageReady = false;
        }
    }

    private static boolean saveStudentData() {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(STUDENTS_FILE, false))) {
            for (int i = 0; i < studentCount; i++) {
                writer.write(studentIDs[i] + "|"
                        + studentStatus[i] + "|"
                        + studentPasswordData[i] + "|"
                        + encodeText(studentNames[i]) + "|"
                        + encodeText(studentProgress[i]) + "|"
                        + studentLockUntil[i] + "|");
                writer.newLine();
            }
            return true;
        } catch (IOException exception) {
            return false;
        }
    }

    private static boolean saveProfessorData() {
        if (professorID == null || professorEmail == null || professorPasswordData == null) {
            return false;
        }

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(PROFESSOR_FILE, false))) {
            writer.write(professorID + "|"
                    + encodeText(professorEmail) + "|"
                    + professorPasswordData + "|"
                    + professorLockUntil);
            writer.newLine();
            return true;
        } catch (IOException exception) {
            return false;
        }
    }

    private static boolean isValidStoredPasswordData(String passwordData) {
        if (passwordData == null) {
            return false;
        }
        String[] parts = passwordData.split(":", -1);
        if (parts.length != 2) {
            return false;
        }
        try {
            byte[] salt = Base64.getDecoder().decode(parts[0]);
            byte[] hash = Base64.getDecoder().decode(parts[1]);
            return salt.length == SALT_LENGTH_BYTES && hash.length == HASH_LENGTH_BITS / 8;
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    private static String encodeText(String value) {
        if (value == null) {
            value = "";
        }
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodeText(String value) {
        byte[] decoded = Base64.getDecoder().decode(value);
        return new String(decoded, StandardCharsets.UTF_8);
    }
}
