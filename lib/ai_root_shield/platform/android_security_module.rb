# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'

module AiRootShield
  module Platform
    # Android-specific security module with SafetyNet and Play Integrity API integration
    class AndroidSecurityModule
      # SafetyNet API response codes
      SAFETYNET_SUCCESS = 'SUCCESS'
      SAFETYNET_NETWORK_ERROR = 'NETWORK_ERROR'
      SAFETYNET_API_NOT_AVAILABLE = 'API_NOT_AVAILABLE'
      
      # Play Integrity API verdict types
      PLAY_INTEGRITY_MEETS_DEVICE_INTEGRITY = 'MEETS_DEVICE_INTEGRITY'
      PLAY_INTEGRITY_MEETS_BASIC_INTEGRITY = 'MEETS_BASIC_INTEGRITY'
      PLAY_INTEGRITY_MEETS_STRONG_INTEGRITY = 'MEETS_STRONG_INTEGRITY'
      
      def initialize(api_key: nil, package_name: nil)
        @api_key = api_key
        @package_name = package_name
        @cache = {}
      end
      
      # Analyze Android device security using SafetyNet and Play Integrity APIs
      def analyze_device_security(device_logs)
        results = {
          safetynet: analyze_safetynet(device_logs),
          play_integrity: analyze_play_integrity(device_logs),
          hardware_security: analyze_hardware_security(device_logs),
          system_integrity: analyze_system_integrity(device_logs),
          risk_factors: [],
          risk_score: 0
        }
        
        calculate_android_risk_score(results)
        results
      end
      
      private
      
      # Analyze SafetyNet Attestation API results
      def analyze_safetynet(device_logs)
        safetynet_data = device_logs.dig('safetynet') || {}
        
        {
          basic_integrity: safetynet_data['basicIntegrity'] || false,
          cts_profile_match: safetynet_data['ctsProfileMatch'] || false,
          evaluation_type: safetynet_data['evaluationType'] || 'UNKNOWN',
          nonce_verified: verify_safetynet_nonce(safetynet_data['nonce']),
          timestamp: safetynet_data['timestampMs'],
          advice: parse_safetynet_advice(safetynet_data['advice'])
        }
      end
      
      # Analyze Play Integrity API results
      def analyze_play_integrity(device_logs)
        integrity_data = device_logs.dig('play_integrity') || {}
        
        {
          device_verdict: integrity_data.dig('deviceIntegrity', 'deviceRecognitionVerdict') || [],
          app_verdict: integrity_data.dig('appIntegrity', 'verdict') || 'UNKNOWN',
          account_verdict: integrity_data.dig('accountDetails', 'verdict') || 'UNKNOWN',
          environment_verdict: integrity_data.dig('environmentDetails', 'verdict') || 'UNKNOWN',
          meets_device_integrity: check_device_integrity_verdict(integrity_data),
          app_licensing_verdict: integrity_data.dig('appIntegrity', 'appLicensingVerdict')
        }
      end
      
      # Analyze hardware-based security features
      def analyze_hardware_security(device_logs)
        hardware_data = device_logs.dig('hardware_security') || {}
        
        {
          tee_available: hardware_data['teeAvailable'] || false,
          secure_element_available: hardware_data['seAvailable'] || false,
          hardware_keystore: hardware_data['hardwareKeystore'] || false,
          biometric_hardware: analyze_biometric_hardware(hardware_data),
          strongbox_available: hardware_data['strongboxAvailable'] || false,
          verified_boot: hardware_data['verifiedBoot'] || false,
          dm_verity_enabled: hardware_data['dmVerityEnabled'] || false
        }
      end
      
      # Analyze Android system integrity
      def analyze_system_integrity(device_logs)
        system_data = device_logs.dig('system_integrity') || {}
        
        {
          selinux_enforcing: system_data['selinuxEnforcing'] || false,
          verified_boot_state: system_data['verifiedBootState'] || 'UNKNOWN',
          bootloader_locked: system_data['bootloaderLocked'] || false,
          system_partition_verified: system_data['systemPartitionVerified'] || false,
          vendor_partition_verified: system_data['vendorPartitionVerified'] || false,
          build_tags: analyze_build_tags(system_data['buildTags']),
          adb_enabled: system_data['adbEnabled'] || false,
          developer_options_enabled: system_data['developerOptionsEnabled'] || false
        }
      end
      
      # Verify SafetyNet nonce for replay attack protection
      def verify_safetynet_nonce(nonce)
        return false unless nonce
        
        # Implement nonce verification logic
        # This should check against your server-side generated nonce
        cached_nonce = @cache[:expected_nonce]
        return false unless cached_nonce
        
        nonce == cached_nonce
      end
      
      # Parse SafetyNet advice for specific security issues
      def parse_safetynet_advice(advice)
        return [] unless advice.is_a?(Array)
        
        parsed_advice = []
        advice.each do |item|
          case item
          when 'LOCK_SCREEN_SECURED'
            parsed_advice << { type: 'SECURITY', message: 'Device has secure lock screen' }
          when 'NOT_FOR_PRODUCTION'
            parsed_advice << { type: 'WARNING', message: 'Device not suitable for production use' }
          when 'RESTORE_TO_FACTORY_ROM'
            parsed_advice << { type: 'CRITICAL', message: 'Device ROM has been modified' }
          else
            parsed_advice << { type: 'INFO', message: item }
          end
        end
        
        parsed_advice
      end
      
      # Check Play Integrity device verdict
      def check_device_integrity_verdict(integrity_data)
        verdicts = integrity_data.dig('deviceIntegrity', 'deviceRecognitionVerdict') || []
        
        {
          meets_device_integrity: verdicts.include?(PLAY_INTEGRITY_MEETS_DEVICE_INTEGRITY),
          meets_basic_integrity: verdicts.include?(PLAY_INTEGRITY_MEETS_BASIC_INTEGRITY),
          meets_strong_integrity: verdicts.include?(PLAY_INTEGRITY_MEETS_STRONG_INTEGRITY)
        }
      end
      
      # Analyze biometric hardware consistency
      def analyze_biometric_hardware(hardware_data)
        biometric_data = hardware_data['biometrics'] || {}
        
        {
          fingerprint_available: biometric_data['fingerprintAvailable'] || false,
          face_available: biometric_data['faceAvailable'] || false,
          iris_available: biometric_data['irisAvailable'] || false,
          biometric_prompt_supported: biometric_data['biometricPromptSupported'] || false,
          hardware_level: biometric_data['hardwareLevel'] || 'NONE',
          enrolled_biometrics: biometric_data['enrolledBiometrics'] || 0
        }
      end
      
      # Analyze Android build tags for security implications
      def analyze_build_tags(build_tags)
        return { secure: false, tags: [] } unless build_tags
        
        tags = build_tags.split(',').map(&:strip)
        secure_tags = ['release-keys']
        insecure_tags = ['test-keys', 'dev-keys', 'debug']
        
        {
          secure: (tags & secure_tags).any? && (tags & insecure_tags).empty?,
          tags: tags,
          has_release_keys: tags.include?('release-keys'),
          has_test_keys: tags.include?('test-keys'),
          has_debug_keys: tags.include?('debug')
        }
      end
      
      # Calculate Android-specific risk score
      def calculate_android_risk_score(results)
        risk_score = 0
        risk_factors = []
        
        # SafetyNet analysis
        safetynet = results[:safetynet]
        unless safetynet[:basic_integrity]
          risk_score += 25
          risk_factors << 'SAFETYNET_BASIC_INTEGRITY_FAILED'
        end
        
        unless safetynet[:cts_profile_match]
          risk_score += 20
          risk_factors << 'SAFETYNET_CTS_PROFILE_MISMATCH'
        end
        
        # Play Integrity analysis
        play_integrity = results[:play_integrity]
        unless play_integrity[:meets_device_integrity][:meets_device_integrity]
          risk_score += 30
          risk_factors << 'PLAY_INTEGRITY_DEVICE_INTEGRITY_FAILED'
        end
        
        if play_integrity[:app_verdict] != 'PLAY_RECOGNIZED'
          risk_score += 15
          risk_factors << 'PLAY_INTEGRITY_APP_NOT_RECOGNIZED'
        end
        
        # Hardware security analysis
        hardware = results[:hardware_security]
        unless hardware[:tee_available]
          risk_score += 10
          risk_factors << 'TEE_NOT_AVAILABLE'
        end
        
        unless hardware[:hardware_keystore]
          risk_score += 8
          risk_factors << 'HARDWARE_KEYSTORE_UNAVAILABLE'
        end
        
        # System integrity analysis
        system = results[:system_integrity]
        unless system[:selinux_enforcing]
          risk_score += 20
          risk_factors << 'SELINUX_NOT_ENFORCING'
        end
        
        unless system[:bootloader_locked]
          risk_score += 25
          risk_factors << 'BOOTLOADER_UNLOCKED'
        end
        
        unless system[:build_tags][:secure]
          risk_score += 15
          risk_factors << 'INSECURE_BUILD_TAGS'
        end
        
        if system[:adb_enabled]
          risk_score += 5
          risk_factors << 'ADB_ENABLED'
        end
        
        results[:risk_score] = [risk_score, 100].min
        results[:risk_factors] = risk_factors
      end
      
      # Set expected nonce for SafetyNet verification
      def set_expected_nonce(nonce)
        @cache[:expected_nonce] = nonce
      end
      
      # Generate SafetyNet request with proper nonce
      def generate_safetynet_request
        nonce = SecureRandom.base64(32)
        set_expected_nonce(nonce)
        
        {
          nonce: nonce,
          timestamp: Time.now.to_i * 1000,
          package_name: @package_name
        }
      end
    end
  end
end
