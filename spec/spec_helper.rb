# frozen_string_literal: true

require "bundler/setup"
require "ai_root_shield"
require "json"
require "tempfile"

RSpec.configure do |config|
  # Enable flags like --only-failures and --next-failure
  config.example_status_persistence_file_path = ".rspec_status"

  # Disable RSpec exposing methods globally on `Module` and `main`
  config.disable_monkey_patching!

  config.expect_with :rspec do |c|
    c.syntax = :expect
  end

  # Helper methods for tests
  config.include Module.new {
    def create_temp_device_log(data)
      file = Tempfile.new(['device_log', '.json'])
      file.write(JSON.pretty_generate(data))
      file.close
      file.path
    end

    def sample_android_device_data
      {
        platform: "android",
        system_info: {
          os_version: "Android 11",
          kernel_version: "4.19.95-g0123456789ab",
          build_fingerprint: "google/flame/flame:11/RQ3A.210905.001/7511028:user/release-keys",
          bootloader_status: "locked",
          selinux_status: "enforcing",
          developer_options: false
        },
        installed_packages: [
          { name: "com.android.chrome", signature: "release-keys" }
        ],
        file_system: {
          suspicious_files: [],
          system_binaries: ["/system/bin/sh"],
          writable_system_dirs: []
        },
        processes: [],
        network_config: {
          proxy_settings: { enabled: false },
          vpn_active: false,
          certificates: []
        },
        security_settings: {
          screen_lock_enabled: true,
          encryption_enabled: true,
          unknown_sources: false,
          usb_debugging: false
        },
        hardware_info: {
          device_model: "Pixel 4",
          manufacturer: "Google",
          sensors: ["accelerometer", "gyroscope", "magnetometer", "proximity", "light"],
          baseband_version: "g7250-00042-200421-B-6404797",
          serial_number: "HT1ABC123456"
        },
        certificates: [
          {
            "subject" => "CN=Google Inc, O=Google Inc, C=US",
            "issuer" => "CN=GeoTrust Global CA, O=GeoTrust Inc., C=US",
            "not_after" => "2025-12-31T23:59:59Z"
          }
        ],
        logs: []
      }
    end

    def rooted_android_device_data
      data = sample_android_device_data.dup
      data[:system_info] = data[:system_info].dup
      data[:file_system] = data[:file_system].dup
      data[:installed_packages] = data[:installed_packages].dup
      
      data[:system_info][:selinux_status] = "permissive"
      data[:system_info][:bootloader_status] = "unlocked"
      data[:file_system][:suspicious_files] = ["/system/bin/su", "/system/xbin/su"]
      data[:installed_packages] << { "name" => "eu.chainfire.supersu", "signature" => "test-keys" }
      data
    end
  }
end
