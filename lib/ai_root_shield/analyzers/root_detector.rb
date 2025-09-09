# frozen_string_literal: true

module AiRootShield
  module Analyzers
    # Detects root/jailbreak indicators on Android and iOS devices
    class RootDetector
      # Known root/jailbreak binaries and files
      ROOT_BINARIES = %w[
        /system/bin/su
        /system/xbin/su
        /sbin/su
        /vendor/bin/su
        /system/app/Superuser.apk
        /system/app/SuperSU.apk
        /system/etc/init.d/99SuperSUDaemon
        /dev/com.koushikdutta.superuser.daemon/
        /system/xbin/daemonsu
        /system/xbin/sugote
        /system/xbin/sugote-mksh
        /system/xbin/supolicy
        /system/bin/.ext/.su
        /cache/su
        /data/local/su
        /data/local/bin/su
        /data/local/xbin/su
        /system/sd/xbin/su
        /system/bin/failsafe/su
        /data/local/tmp/su
      ].freeze

      JAILBREAK_FILES = %w[
        /Applications/Cydia.app
        /Library/MobileSubstrate/MobileSubstrate.dylib
        /bin/bash
        /usr/sbin/sshd
        /etc/apt
        /private/var/lib/apt/
        /private/var/lib/cydia
        /private/var/mobile/Library/SBSettings/Themes
        /Library/MobileSubstrate/DynamicLibraries/Veency.plist
        /Library/MobileSubstrate/DynamicLibraries/LiveClock.plist
        /System/Library/LaunchDaemons/com.ikey.bbot.plist
        /System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist
        /etc/ssh/sshd_config
        /var/tmp/cydia.log
        /Applications/Icy.app
        /Applications/MxTube.app
        /Applications/RockApp.app
        /Applications/blackra1n.app
        /Applications/SBSettings.app
        /Applications/FakeCarrier.app
        /Applications/WinterBoard.app
        /Applications/IntelliScreen.app
      ].freeze

      ROOT_PACKAGES = %w[
        com.noshufou.android.su
        com.noshufou.android.su.elite
        eu.chainfire.supersu
        com.koushikdutta.superuser
        com.thirdparty.superuser
        com.yellowes.su
        com.koushikdutta.rommanager
        com.koushikdutta.rommanager.license
        com.dimonvideo.luckypatcher
        com.chelpus.lackypatch
        com.ramdroid.appquarantine
        com.ramdroid.appquarantinepro
        com.topjohnwu.magisk
        de.robv.android.xposed.installer
        com.saurik.substrate
      ].freeze

      JAILBREAK_PACKAGES = %w[
        cydia
        apt7
        com.saurik.substrate.safemode
        com.bigboss.categories.sbsettings
        com.exile90.icleanerpro
        winterboard
        com.saurik.cydia.startup
        com.saurik.mobilesubstrate
        com.rpetrich.rocketbootstrap
        preferenceloader
        applist
        com.saurik.substrate
      ].freeze

      def analyze(device_data)
        factors = []
        risk_score = 0

        # Check for root/jailbreak based on platform
        case device_data[:platform]
        when "android"
          android_result = check_android_root(device_data)
          factors.concat(android_result[:factors])
          risk_score += android_result[:risk_score]
        when "ios"
          ios_result = check_ios_jailbreak(device_data)
          factors.concat(ios_result[:factors])
          risk_score += ios_result[:risk_score]
        end

        {
          factors: factors,
          risk_score: [risk_score, 100].min
        }
      end

      private

      def check_android_root(device_data)
        factors = []
        risk_score = 0

        # Check for root binaries in file system
        root_binaries_found = check_root_binaries(device_data[:file_system])
        factors.concat(root_binaries_found)
        risk_score += root_binaries_found.length * 15

        # Check for root packages
        root_packages_found = check_root_packages(device_data[:installed_packages])
        factors.concat(root_packages_found)
        risk_score += root_packages_found.length * 12

        # Check SELinux status
        selinux_factor = check_selinux_status(device_data[:system_info])
        factors << selinux_factor if selinux_factor
        risk_score += 20 if selinux_factor

        # Check bootloader status
        bootloader_factor = check_bootloader_status(device_data[:system_info])
        factors << bootloader_factor if bootloader_factor
        risk_score += 15 if bootloader_factor

        # Check for suspicious system properties
        prop_factors = check_system_properties(device_data[:system_info])
        factors.concat(prop_factors)
        risk_score += prop_factors.length * 8

        {
          factors: factors,
          risk_score: risk_score
        }
      end

      def check_ios_jailbreak(device_data)
        factors = []
        risk_score = 0

        # Check for jailbreak files
        jailbreak_files_found = check_jailbreak_files(device_data[:file_system])
        factors.concat(jailbreak_files_found)
        risk_score += jailbreak_files_found.length * 18

        # Check for jailbreak packages/apps
        jailbreak_packages_found = check_jailbreak_packages(device_data[:installed_packages])
        factors.concat(jailbreak_packages_found)
        risk_score += jailbreak_packages_found.length * 15

        # Check for suspicious URL schemes
        url_scheme_factors = check_url_schemes(device_data)
        factors.concat(url_scheme_factors)
        risk_score += url_scheme_factors.length * 10

        {
          factors: factors,
          risk_score: risk_score
        }
      end

      def check_root_binaries(file_system)
        factors = []
        suspicious_files = file_system[:suspicious_files] || []
        system_binaries = file_system[:system_binaries] || []
        
        all_files = suspicious_files + system_binaries

        ROOT_BINARIES.each do |binary_path|
          if all_files.any? { |file| file.to_s.include?(binary_path) }
            factors << "ROOT_SU_FOUND"
            break
          end
        end

        # Check for Superuser APK
        if all_files.any? { |file| file.to_s.include?("Superuser.apk") }
          factors << "ROOT_SUPERUSER_APK"
        end

        factors
      end

      def check_root_packages(packages)
        factors = []
        package_names = packages.map { |pkg| pkg.is_a?(Hash) ? pkg["name"] : pkg.to_s }

        ROOT_PACKAGES.each do |root_pkg|
          if package_names.any? { |pkg| pkg&.include?(root_pkg) }
            case root_pkg
            when /magisk/i
              factors << "ROOT_MAGISK_DETECTED"
            when /xposed/i
              factors << "ROOT_XPOSED_DETECTED"
            when /supersu|superuser/i
              factors << "ROOT_SUPERUSER_DETECTED"
            else
              factors << "ROOT_PACKAGE_DETECTED"
            end
          end
        end

        factors
      end

      def check_jailbreak_files(file_system)
        factors = []
        suspicious_files = file_system[:suspicious_files] || []
        
        JAILBREAK_FILES.each do |jb_file|
          if suspicious_files.any? { |file| file.to_s.include?(jb_file) }
            if jb_file.include?("Cydia")
              factors << "JAILBREAK_CYDIA"
            elsif jb_file.include?("MobileSubstrate")
              factors << "JAILBREAK_SUBSTRATE"
            else
              factors << "JAILBREAK_FILE_DETECTED"
            end
          end
        end

        factors
      end

      def check_jailbreak_packages(packages)
        factors = []
        package_names = packages.map { |pkg| pkg.is_a?(Hash) ? pkg["name"] : pkg.to_s }

        JAILBREAK_PACKAGES.each do |jb_pkg|
          if package_names.any? { |pkg| pkg&.include?(jb_pkg) }
            factors << "JAILBREAK_PACKAGE_DETECTED"
          end
        end

        factors
      end

      def check_selinux_status(system_info)
        selinux_status = system_info[:selinux_status]
        return "SELINUX_PERMISSIVE" if selinux_status&.downcase&.include?("permissive")
        return "SELINUX_DISABLED" if selinux_status&.downcase&.include?("disabled")
        
        nil
      end

      def check_bootloader_status(system_info)
        bootloader_status = system_info[:bootloader_status]
        return "BOOTLOADER_UNLOCKED" if bootloader_status&.downcase&.include?("unlocked")
        
        nil
      end

      def check_system_properties(system_info)
        factors = []
        
        # Check developer options
        if system_info[:developer_options] == true
          factors << "DEVELOPER_OPTIONS_ENABLED"
        end

        # Check build fingerprint for custom ROMs
        fingerprint = system_info[:build_fingerprint]
        if fingerprint&.include?("test-keys") || fingerprint&.include?("unofficial")
          factors << "CUSTOM_ROM_DETECTED"
        end

        factors
      end

      def check_url_schemes(device_data)
        factors = []
        
        # This would typically check if the device can open jailbreak-specific URL schemes
        # For now, we'll check if there are any suspicious network configurations
        # that might indicate jailbreak tweaks
        
        factors
      end
    end
  end
end
