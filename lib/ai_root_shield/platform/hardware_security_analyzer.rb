# frozen_string_literal: true

require 'json'
require 'digest'

module AiRootShield
  module Platform
    # Cross-platform hardware security analyzer for TEE/SE and biometric consistency
    class HardwareSecurityAnalyzer
      # Hardware security levels
      SECURITY_LEVELS = {
        none: 0,
        software: 1,
        trusted_environment: 2,
        secure_element: 3,
        strongbox: 4
      }.freeze
      
      # Biometric authentication types
      BIOMETRIC_TYPES = {
        fingerprint: 'fingerprint',
        face: 'face',
        iris: 'iris',
        voice: 'voice',
        palm: 'palm'
      }.freeze
      
      def initialize
        @hardware_cache = {}
      end
      
      # Comprehensive hardware security analysis
      def analyze_hardware_security(device_logs, platform)
        results = {
          platform: platform,
          tee_analysis: analyze_trusted_execution_environment(device_logs, platform),
          secure_element_analysis: analyze_secure_element(device_logs, platform),
          biometric_analysis: analyze_biometric_consistency(device_logs, platform),
          hardware_attestation: analyze_hardware_attestation(device_logs, platform),
          crypto_capabilities: analyze_crypto_capabilities(device_logs, platform),
          tamper_detection: analyze_tamper_detection(device_logs, platform),
          risk_factors: [],
          security_score: 0
        }
        
        calculate_hardware_security_score(results)
        results
      end
      
      private
      
      # Analyze Trusted Execution Environment (TEE)
      def analyze_trusted_execution_environment(device_logs, platform)
        tee_data = device_logs.dig('hardware_security', 'tee') || {}
        
        case platform.downcase
        when 'android'
          analyze_android_tee(tee_data)
        when 'ios'
          analyze_ios_secure_enclave(tee_data)
        else
          analyze_generic_tee(tee_data)
        end
      end
      
      # Analyze Android TEE (TrustZone)
      def analyze_android_tee(tee_data)
        {
          available: tee_data['available'] || false,
          implementation: tee_data['implementation'] || 'unknown',
          version: tee_data['version'],
          secure_storage: tee_data['secureStorage'] || false,
          key_attestation: tee_data['keyAttestation'] || false,
          biometric_support: tee_data['biometricSupport'] || false,
          strongbox_available: tee_data['strongboxAvailable'] || false,
          hardware_keystore_level: determine_keystore_level(tee_data),
          attestation_keys: tee_data['attestationKeys'] || [],
          secure_boot_verified: tee_data['secureBootVerified'] || false
        }
      end
      
      # Analyze iOS Secure Enclave
      def analyze_ios_secure_enclave(tee_data)
        {
          available: tee_data['secureEnclaveAvailable'] || false,
          processor_type: tee_data['processorType'] || 'unknown',
          secure_boot_chain: tee_data['secureBootChain'] || false,
          uid_available: tee_data['uidAvailable'] || false,
          gid_available: tee_data['gidAvailable'] || false,
          biometric_keys_protected: tee_data['biometricKeysProtected'] || false,
          keychain_hardware_protection: tee_data['keychainHardwareProtection'] || false,
          sep_firmware_version: tee_data['sepFirmwareVersion'],
          secure_neural_engine: tee_data['secureNeuralEngine'] || false
        }
      end
      
      # Analyze generic TEE implementation
      def analyze_generic_tee(tee_data)
        {
          available: tee_data['available'] || false,
          implementation: tee_data['implementation'] || 'unknown',
          security_level: tee_data['securityLevel'] || 'software',
          secure_storage: tee_data['secureStorage'] || false,
          crypto_operations: tee_data['cryptoOperations'] || false
        }
      end
      
      # Analyze Secure Element capabilities
      def analyze_secure_element(device_logs, platform)
        se_data = device_logs.dig('hardware_security', 'secure_element') || {}
        
        {
          available: se_data['available'] || false,
          type: se_data['type'] || 'none',
          applets_installed: se_data['appletsInstalled'] || [],
          nfc_secure_element: se_data['nfcSecureElement'] || false,
          embedded_secure_element: se_data['embeddedSecureElement'] || false,
          sim_secure_element: se_data['simSecureElement'] || false,
          payment_capabilities: analyze_payment_capabilities(se_data),
          certification_level: se_data['certificationLevel'] || 'none',
          tamper_resistance: se_data['tamperResistance'] || false
        }
      end
      
      # Analyze biometric consistency and security
      def analyze_biometric_consistency(device_logs, platform)
        biometric_data = device_logs.dig('hardware_security', 'biometrics') || {}
        
        {
          available_types: determine_available_biometrics(biometric_data, platform),
          enrollment_consistency: check_enrollment_consistency(biometric_data),
          template_security: analyze_template_security(biometric_data, platform),
          liveness_detection: analyze_liveness_detection(biometric_data),
          anti_spoofing: analyze_anti_spoofing(biometric_data),
          hardware_integration: analyze_biometric_hardware_integration(biometric_data, platform),
          privacy_protection: analyze_biometric_privacy(biometric_data),
          performance_metrics: analyze_biometric_performance(biometric_data)
        }
      end
      
      # Analyze hardware attestation capabilities
      def analyze_hardware_attestation(device_logs, platform)
        attestation_data = device_logs.dig('hardware_security', 'attestation') || {}
        
        case platform.downcase
        when 'android'
          analyze_android_attestation(attestation_data)
        when 'ios'
          analyze_ios_attestation(attestation_data)
        else
          analyze_generic_attestation(attestation_data)
        end
      end
      
      # Analyze Android hardware attestation
      def analyze_android_attestation(attestation_data)
        {
          key_attestation_supported: attestation_data['keyAttestationSupported'] || false,
          attestation_security_level: attestation_data['attestationSecurityLevel'] || 'software',
          device_id_attestation: attestation_data['deviceIdAttestation'] || false,
          verified_boot_key: attestation_data['verifiedBootKey'],
          verified_boot_hash: attestation_data['verifiedBootHash'],
          attestation_certificate_chain: attestation_data['attestationCertificateChain'] || [],
          root_of_trust: analyze_root_of_trust(attestation_data['rootOfTrust'] || {})
        }
      end
      
      # Analyze iOS device attestation
      def analyze_ios_attestation(attestation_data)
        {
          device_check_supported: attestation_data['deviceCheckSupported'] || false,
          app_attest_supported: attestation_data['appAttestSupported'] || false,
          attestation_key_available: attestation_data['attestationKeyAvailable'] || false,
          device_identity_verified: attestation_data['deviceIdentityVerified'] || false,
          secure_boot_measurements: attestation_data['secureBootMeasurements'] || [],
          system_integrity_protection: attestation_data['systemIntegrityProtection'] || false
        }
      end
      
      # Analyze cryptographic capabilities
      def analyze_crypto_capabilities(device_logs, platform)
        crypto_data = device_logs.dig('hardware_security', 'crypto') || {}
        
        {
          hardware_rng: crypto_data['hardwareRng'] || false,
          aes_hardware_acceleration: crypto_data['aesHardwareAcceleration'] || false,
          ecc_support: crypto_data['eccSupport'] || false,
          rsa_support: crypto_data['rsaSupport'] || false,
          key_derivation_hardware: crypto_data['keyDerivationHardware'] || false,
          secure_key_storage: crypto_data['secureKeyStorage'] || false,
          crypto_coprocessor: crypto_data['cryptoCoprocessor'] || false,
          quantum_resistance: crypto_data['quantumResistance'] || false,
          supported_algorithms: crypto_data['supportedAlgorithms'] || []
        }
      end
      
      # Analyze tamper detection capabilities
      def analyze_tamper_detection(device_logs, platform)
        tamper_data = device_logs.dig('hardware_security', 'tamper_detection') || {}
        
        {
          physical_tamper_detection: tamper_data['physicalTamperDetection'] || false,
          voltage_attack_protection: tamper_data['voltageAttackProtection'] || false,
          frequency_attack_protection: tamper_data['frequencyAttackProtection'] || false,
          temperature_monitoring: tamper_data['temperatureMonitoring'] || false,
          case_opening_detection: tamper_data['caseOpeningDetection'] || false,
          debug_interface_protection: tamper_data['debugInterfaceProtection'] || false,
          side_channel_protection: tamper_data['sideChannelProtection'] || false,
          fault_injection_protection: tamper_data['faultInjectionProtection'] || false
        }
      end
      
      # Determine Android keystore security level
      def determine_keystore_level(tee_data)
        if tee_data['strongboxAvailable']
          SECURITY_LEVELS[:strongbox]
        elsif tee_data['available'] && tee_data['keyAttestation']
          SECURITY_LEVELS[:trusted_environment]
        elsif tee_data['secureStorage']
          SECURITY_LEVELS[:software]
        else
          SECURITY_LEVELS[:none]
        end
      end
      
      # Analyze payment capabilities of secure element
      def analyze_payment_capabilities(se_data)
        payment_data = se_data['payment'] || {}
        
        {
          contactless_payment: payment_data['contactlessPayment'] || false,
          emv_support: payment_data['emvSupport'] || false,
          tokenization_support: payment_data['tokenizationSupport'] || false,
          payment_applets: payment_data['paymentApplets'] || [],
          certification_schemes: payment_data['certificationSchemes'] || []
        }
      end
      
      # Determine available biometric types
      def determine_available_biometrics(biometric_data, platform)
        available = []
        
        BIOMETRIC_TYPES.each do |type, key|
          if biometric_data["#{key}Available"] || biometric_data["#{key}_available"]
            available << {
              type: type,
              enrolled: biometric_data["#{key}Enrolled"] || biometric_data["#{key}_enrolled"] || false,
              hardware_level: biometric_data["#{key}HardwareLevel"] || 'software'
            }
          end
        end
        
        available
      end
      
      # Check biometric enrollment consistency
      def check_enrollment_consistency(biometric_data)
        consistency_data = biometric_data['consistency'] || {}
        
        {
          enrollment_changes_detected: consistency_data['enrollmentChangesDetected'] || false,
          template_modifications: consistency_data['templateModifications'] || false,
          unusual_enrollment_patterns: consistency_data['unusualEnrollmentPatterns'] || false,
          multiple_user_detection: consistency_data['multipleUserDetection'] || false,
          enrollment_timestamp_anomalies: consistency_data['enrollmentTimestampAnomalies'] || false
        }
      end
      
      # Analyze biometric template security
      def analyze_template_security(biometric_data, platform)
        template_data = biometric_data['template_security'] || {}
        
        {
          hardware_protected: template_data['hardwareProtected'] || false,
          encrypted_storage: template_data['encryptedStorage'] || false,
          template_isolation: template_data['templateIsolation'] || false,
          secure_matching: template_data['secureMatching'] || false,
          template_diversity: template_data['templateDiversity'] || 'unknown',
          revocation_support: template_data['revocationSupport'] || false
        }
      end
      
      # Analyze liveness detection capabilities
      def analyze_liveness_detection(biometric_data)
        liveness_data = biometric_data['liveness_detection'] || {}
        
        {
          active_liveness: liveness_data['activeLiveness'] || false,
          passive_liveness: liveness_data['passiveLiveness'] || false,
          challenge_response: liveness_data['challengeResponse'] || false,
          motion_detection: liveness_data['motionDetection'] || false,
          depth_sensing: liveness_data['depthSensing'] || false,
          infrared_detection: liveness_data['infraredDetection'] || false
        }
      end
      
      # Analyze anti-spoofing measures
      def analyze_anti_spoofing(biometric_data)
        spoofing_data = biometric_data['anti_spoofing'] || {}
        
        {
          presentation_attack_detection: spoofing_data['presentationAttackDetection'] || false,
          material_detection: spoofing_data['materialDetection'] || false,
          replay_attack_protection: spoofing_data['replayAttackProtection'] || false,
          deepfake_detection: spoofing_data['deepfakeDetection'] || false,
          synthetic_detection: spoofing_data['syntheticDetection'] || false
        }
      end
      
      # Analyze biometric hardware integration
      def analyze_biometric_hardware_integration(biometric_data, platform)
        integration_data = biometric_data['hardware_integration'] || {}
        
        {
          dedicated_processor: integration_data['dedicatedProcessor'] || false,
          secure_sensor_channel: integration_data['secureSensorChannel'] || false,
          tamper_resistant_sensor: integration_data['tamperResistantSensor'] || false,
          encrypted_communication: integration_data['encryptedCommunication'] || false,
          sensor_authentication: integration_data['sensorAuthentication'] || false
        }
      end
      
      # Analyze biometric privacy protection
      def analyze_biometric_privacy(biometric_data)
        privacy_data = biometric_data['privacy'] || {}
        
        {
          template_protection: privacy_data['templateProtection'] || false,
          cancelable_biometrics: privacy_data['cancelableBiometrics'] || false,
          privacy_preserving_matching: privacy_data['privacyPreservingMatching'] || false,
          data_minimization: privacy_data['dataMinimization'] || false,
          consent_management: privacy_data['consentManagement'] || false
        }
      end
      
      # Analyze biometric performance metrics
      def analyze_biometric_performance(biometric_data)
        performance_data = biometric_data['performance'] || {}
        
        {
          false_acceptance_rate: performance_data['falseAcceptanceRate'] || 'unknown',
          false_rejection_rate: performance_data['falseRejectionRate'] || 'unknown',
          matching_speed: performance_data['matchingSpeed'] || 'unknown',
          template_size: performance_data['templateSize'] || 'unknown',
          enrollment_time: performance_data['enrollmentTime'] || 'unknown'
        }
      end
      
      # Analyze generic attestation
      def analyze_generic_attestation(attestation_data)
        {
          supported: attestation_data['supported'] || false,
          security_level: attestation_data['securityLevel'] || 'software',
          certificate_chain: attestation_data['certificateChain'] || [],
          device_identity: attestation_data['deviceIdentity'] || false
        }
      end
      
      # Analyze root of trust for Android
      def analyze_root_of_trust(root_data)
        {
          verified_boot_key: root_data['verifiedBootKey'],
          device_locked: root_data['deviceLocked'] || false,
          verified_boot_state: root_data['verifiedBootState'] || 'unknown',
          verified_boot_hash: root_data['verifiedBootHash']
        }
      end
      
      # Calculate overall hardware security score
      def calculate_hardware_security_score(results)
        score = 0
        risk_factors = []
        
        # TEE Analysis
        tee = results[:tee_analysis]
        if tee[:available]
          score += 20
        else
          risk_factors << 'HARDWARE_TEE_UNAVAILABLE'
        end
        
        if tee[:secure_storage] || tee[:keychain_hardware_protection]
          score += 15
        else
          risk_factors << 'HARDWARE_SECURE_STORAGE_UNAVAILABLE'
        end
        
        # Secure Element Analysis
        se = results[:secure_element_analysis]
        if se[:available]
          score += 15
        else
          risk_factors << 'HARDWARE_SECURE_ELEMENT_UNAVAILABLE'
        end
        
        if se[:tamper_resistance]
          score += 10
        else
          risk_factors << 'HARDWARE_TAMPER_RESISTANCE_UNAVAILABLE'
        end
        
        # Biometric Analysis
        biometric = results[:biometric_analysis]
        if biometric[:available_types].any?
          score += 10
          
          # Check for hardware-level biometrics
          hardware_biometrics = biometric[:available_types].select { |b| b[:hardware_level] != 'software' }
          if hardware_biometrics.any?
            score += 10
          else
            risk_factors << 'HARDWARE_BIOMETRIC_SOFTWARE_ONLY'
          end
        else
          risk_factors << 'HARDWARE_BIOMETRIC_UNAVAILABLE'
        end
        
        # Template security
        if biometric[:template_security][:hardware_protected]
          score += 8
        else
          risk_factors << 'HARDWARE_BIOMETRIC_TEMPLATE_NOT_PROTECTED'
        end
        
        # Attestation Analysis
        attestation = results[:hardware_attestation]
        if attestation[:key_attestation_supported] || attestation[:device_check_supported]
          score += 12
        else
          risk_factors << 'HARDWARE_ATTESTATION_UNAVAILABLE'
        end
        
        # Crypto Capabilities
        crypto = results[:crypto_capabilities]
        if crypto[:hardware_rng]
          score += 5
        else
          risk_factors << 'HARDWARE_RNG_UNAVAILABLE'
        end
        
        if crypto[:secure_key_storage]
          score += 5
        else
          risk_factors << 'HARDWARE_SECURE_KEY_STORAGE_UNAVAILABLE'
        end
        
        results[:security_score] = [score, 100].min
        results[:risk_factors] = risk_factors
      end
    end
  end
end
