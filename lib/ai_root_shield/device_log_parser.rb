# frozen_string_literal: true

require "json"

module AiRootShield
  # Parses device logs and extracts relevant security information
  class DeviceLogParser
    class << self
      # Parse device logs from JSON file
      # @param file_path [String] Path to the device logs JSON file
      # @return [Hash] Parsed device data
      def parse(file_path)
        raise Error, "Device logs file not found: #{file_path}" unless File.exist?(file_path)

        raw_data = JSON.parse(File.read(file_path))
        normalize_device_data(raw_data)
      rescue JSON::ParserError => e
        raise Error, "Invalid JSON format in device logs: #{e.message}"
      end

      private

      # Normalize device data into a consistent format
      # @param raw_data [Hash] Raw device data from JSON
      # @return [Hash] Normalized device data
      def normalize_device_data(raw_data)
        {
          platform: detect_platform(raw_data),
          system_info: extract_system_info(raw_data),
          installed_packages: extract_packages(raw_data),
          file_system: extract_file_system_info(raw_data),
          processes: extract_processes(raw_data),
          network_config: extract_network_config(raw_data),
          security_settings: extract_security_settings(raw_data),
          hardware_info: extract_hardware_info(raw_data),
          certificates: extract_certificates(raw_data),
          logs: extract_system_logs(raw_data)
        }
      end

      def detect_platform(data)
        return "android" if data.key?("android") || data.key?("selinux_status")
        return "ios" if data.key?("ios") || data.key?("dyld_info")
        
        "unknown"
      end

      def extract_system_info(data)
        system_info = data["system_info"] || {}
        {
          os_version: system_info["os_version"],
          kernel_version: system_info["kernel_version"],
          build_fingerprint: system_info["build_fingerprint"],
          bootloader_status: system_info["bootloader_status"],
          selinux_status: system_info["selinux_status"],
          developer_options: system_info["developer_options"]
        }
      end

      def extract_packages(data)
        data["installed_packages"] || data["apps"] || []
      end

      def extract_file_system_info(data)
        fs_info = data["file_system"] || {}
        {
          mounted_partitions: fs_info["mounted_partitions"] || [],
          suspicious_files: fs_info["suspicious_files"] || [],
          system_binaries: fs_info["system_binaries"] || [],
          writable_system_dirs: fs_info["writable_system_dirs"] || []
        }
      end

      def extract_processes(data)
        data["running_processes"] || data["processes"] || []
      end

      def extract_network_config(data)
        network = data["network"] || {}
        {
          proxy_settings: network["proxy_settings"],
          vpn_active: network["vpn_active"],
          certificates: network["certificates"] || [],
          tls_config: network["tls_config"]
        }
      end

      def extract_security_settings(data)
        security = data["security"] || {}
        {
          screen_lock_enabled: security["screen_lock_enabled"],
          encryption_enabled: security["encryption_enabled"],
          unknown_sources: security["unknown_sources"],
          usb_debugging: security["usb_debugging"]
        }
      end

      def extract_hardware_info(data)
        hardware = data["hardware"] || {}
        {
          device_model: hardware["device_model"],
          manufacturer: hardware["manufacturer"],
          sensors: hardware["sensors"] || [],
          baseband_version: hardware["baseband_version"],
          serial_number: hardware["serial_number"]
        }
      end

      def extract_certificates(data)
        data["certificates"] || []
      end

      def extract_system_logs(data)
        data["system_logs"] || data["logs"] || []
      end
    end
  end
end
