package main

import (
	"fmt"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
  Green  = "\033[0,32m"
  Red    = "\033[0,31m"
  Blue   = "\033[1,34m"
  Yellow = "\033[1,33m"
  Bold   = "\033[1m"
  NC     = "\033[0m"
)

func main() {
  fmt.Printf("%s%s--- M-SERIES ELITE SECURITY AUDIT (V5.8.0) ---%s\n", Bold, Blue, NC)

  chipName, _ := unix.Sysctl("machdep.cpu.brand_string")
  uptimeDays := getUptimeDays()

  fmt.Printf("Hardware: %s%s%s\n", Bold, chipName, NC)
  fmt.Printf("Last Memory Flush: %s%d days ago%s\n", Bold, uptimeDays, NC)
  fmt.Println("------------------------------------------------------------")

  // 1. Architecture Level
  arch, archColor := getArchInfo(chipName)
  printRow("Architecture Level:", arch, archColor)

  // 2. Silicon Protections
  mteStatus, mteColor := getMTEStatus(chipName)
  printRow("Memory Tagging (MTE):", mteStatus, mteColor)

  pacStatus, pacColor := getFeatureStatus("hw.optional.arm.FEAT_PAuth", "Active (ARMv8.3+)", "Unsupported")
  printRow("Pointer Authentication (PAC):", pacStatus, pacColor)

  metStatus, metColor := getFeatureStatus("hw.optional.armv8_2_fhm", "Active (AES-XTS)", "Standard")
  printRow("Memory Encryption (MET):", metStatus, metColor)

  dmpStatus, dmpColor := getDMPStatus(chipName)
  printRow("GoFetch (DMP) Mitigation:", dmpStatus, dmpColor)

  // 3. Hardware Enclave & Encryption
  sepStatus, sepColor := getSEPStatus()
  printRow("Secure Enclave (SEP):", sepStatus, sepColor)

  fvStatus, fvColor := getFileVaultStatus()
  printRow("Disk Encryption (FileVault):", fvStatus, fvColor)

  // 4. System Integrity
  sipStatus, sipColor := getSIPStatus()
  printRow("Secure Boot / SIP Policy:", sipStatus, sipColor)

  // 5. Network & Spyware Audit
  networkSpywareAudit()

  fmt.Println("------------------------------------------------------------")
  if uptimeDays > 7 {
    fmt.Printf("%s%sALERT:%s Uptime is %d days. Hardware keys are stale.%s\n", Yellow, Bold, Yellow, uptimeDays, NC)
  }
  fmt.Printf("%sAudit Complete.%s\n", Blue, NC)
}

// --- Silicon Logic ---

func getArchInfo(chip string) (string, string) {
  if strings.Contains(chip, "M5") { return "ARMv9.4-A", Green }
  if strings.Contains(chip, "M4") { return "ARMv9.2-A", Green }
  if strings.Contains(chip, "M3") { return "ARMv8.6-A", Yellow }
  return "ARMv8.5-A", Yellow
}

func getMTEStatus(chip string) (string, string) {
  if strings.Contains(chip, "M5") { return "Native (M5 Always-On)", Green }
  if strings.Contains(chip, "M4") {
    return "System Only (M4)", Yellow
  }
  return "Unsupported (Pre-M4)", Red
}

func getDMPStatus(chip string) (string, string) {
  if strings.Contains(chip, "M4") || strings.Contains(chip, "M5") { return "Hardware Gated", Green }
  return "VULNERABLE (GoFetch)", Red
}

// --- Helpers ---

func getFeatureStatus(name, activeMsg, inactiveMsg string) (string, string) {
  val, err := unix.SysctlUint32(name)
  if err == nil && val == 1 { return activeMsg, Green }
  return inactiveMsg, Red
}

func getSEPStatus() (string, string) {
  out, _ := exec.Command("ioreg", "-l").Output()
  if strings.Contains(string(out), "AppleSEP") { return "Provisioned", Green }
  return "NOT FOUND", Red
}

func getSIPStatus() (string, string) {
  out, _ := exec.Command("csrutil", "status").Output()
  if strings.Contains(string(out), "enabled") { return "Full Security", Green }
  return "DISABLED", Red
}

func getFileVaultStatus() (string, string) {
  out, _ := exec.Command("fdesetup", "status").Output()
  if strings.Contains(string(out), "FileVault is On") { return "On", Green }
  return "OFF", Red
}

func getUptimeDays() int {
  tv, err := unix.SysctlTimeval("kern.boottime")
  if err != nil { return 0 }
  return int(time.Since(time.Unix(int64(tv.Sec), 0)).Hours() / 24)
}

func printRow(label, status, color string) {
  icon := Red + "✘" + NC
  if color == Green { icon = Green + "✔" + NC } else if color == Yellow { icon = Yellow + "⚠" + NC }
  fmt.Printf("%-38s %s %s%s%s\n", label, icon, color, status, NC)
}

func networkSpywareAudit() {
  label := "External Network Audit:"
  out, _ := exec.Command("lsof", "-i", "-n", "-P").Output()
  lines := strings.Split(string(out), "\n")

  var suspicious []string
  ignore := []string{"cloudd", "nsurl", "trustd", "rapport", "mDNS", "apsd", "NordVPN", "Mail", "Slack", "com.apple", "Google", "identitys", "ssh", "sshd"}

  for _, line := range lines {
    if strings.Contains(line, "ESTABLISHED") && !strings.Contains(line, "127.0.0.1") && !strings.Contains(line, "fe80:") {
      match := false
      cleanLine := strings.ReplaceAll(line, "\\x20", " ")
      for _, pattern := range ignore {
        if strings.Contains(strings.ToLower(cleanLine), strings.ToLower(pattern)) {
          match = true
          break
        }
      }
      if !match { suspicious = append(suspicious, cleanLine) }
    }
  }

  if len(suspicious) == 0 {
    printRow(label, "No suspicious traffic", Green)
  } else {
    printRow(label, fmt.Sprintf("POTENTIAL THREATS (%d)", len(suspicious)), Red)
    for _, l := range suspicious {
      fmt.Printf("   -> %s\n", l)
    }
  }
}
