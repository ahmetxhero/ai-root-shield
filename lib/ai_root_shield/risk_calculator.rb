# frozen_string_literal: true

module AiRootShield
  # Calculates overall risk scores based on detected security factors
  class RiskCalculator
    # Risk factor weights for different types of threats
    RISK_WEIGHTS = {
      # Root/Jailbreak factors (high risk)
      "ROOT_SU_FOUND" => 25,
      "ROOT_SUPERUSER_APK" => 20,
      "JAILBREAK_CYDIA" => 25,
      "BOOTLOADER_UNLOCKED" => 15,
      "SELINUX_PERMISSIVE" => 20,
      
      # Emulator factors (medium-high risk)
      "EMULATOR_QEMU" => 20,
      "EMULATOR_GENYMOTION" => 18,
      "SIMULATOR_IOS" => 15,
      "MISSING_BASEBAND" => 12,
      "VIRTUAL_SENSORS" => 10,
      
      # Hooking/Instrumentation factors (high risk)
      "FRIDA_GADGET" => 25,
      "XPOSED_FRAMEWORK" => 22,
      "MAGISK_MODULES" => 20,
      "SUBSTRATE_INJECTION" => 18,
      "DEBUGGER_ATTACHED" => 15,
      
      # Integrity factors (medium risk)
      "REPACKAGED_APP" => 18,
      "SIGNATURE_MISMATCH" => 15,
      "DEX_TAMPERED" => 12,
      "BUNDLE_MODIFIED" => 10,
      
      # Network security factors (medium risk)
      "TLS_UNPINNED" => 12,
      "CUSTOM_CA_INSTALLED" => 15,
      "MITM_PROXY_DETECTED" => 18,
      "VPN_SUSPICIOUS" => 8
    }.freeze

    class << self
      # Calculate overall risk score from individual analyzer results
      # @param risk_scores [Array<Integer>] Individual risk scores from analyzers
      # @param factors [Array<String>] Detected risk factors
      # @param ai_confidence [Float, nil] AI confidence score (0.0-1.0)
      # @return [Integer] Overall risk score (0-100)
      def calculate_overall_risk(risk_scores, factors, ai_confidence: nil)
        return 0 if factors.empty?

        # Calculate weighted score based on detected factors
        weighted_score = calculate_weighted_factor_score(factors)
        
        # Calculate average analyzer score
        avg_analyzer_score = risk_scores.empty? ? 0 : (risk_scores.sum.to_f / risk_scores.length)
        
        # Combine weighted factor score (70%) and analyzer average (30%)
        combined_score = (weighted_score * 0.7) + (avg_analyzer_score * 0.3)
        
        # Apply risk amplification for multiple high-risk factors
        amplified_score = apply_risk_amplification(combined_score, factors)
        
        # Apply AI confidence weighting if available
        if ai_confidence && ai_confidence > 0.5
          ai_weight = (ai_confidence - 0.5) * 2  # Scale 0.5-1.0 to 0.0-1.0
          amplified_score *= (1.0 + ai_weight * 0.2)  # Up to 20% boost for high confidence
        end
        
        # Ensure score is within bounds
        [amplified_score.round, 100].min
      end

      # Get risk level description based on score
      # @param score [Integer] Risk score (0-100)
      # @return [String] Risk level description
      def risk_level_description(score)
        case score
        when 0..20
          "LOW"
        when 21..40
          "MEDIUM"
        when 41..70
          "HIGH"
        when 71..100
          "CRITICAL"
        else
          "UNKNOWN"
        end
      end

      # Get recommended actions based on risk factors
      # @param factors [Array<String>] Detected risk factors
      # @return [Array<String>] Recommended security actions
      def recommended_actions(factors)
        actions = []
        
        if has_root_factors?(factors)
          actions << "Block app execution on rooted/jailbroken devices"
        end
        
        if has_emulator_factors?(factors)
          actions << "Implement additional emulator detection measures"
        end
        
        if has_hooking_factors?(factors)
          actions << "Enable anti-tampering and runtime protection"
        end
        
        if has_network_factors?(factors)
          actions << "Enforce certificate pinning and secure communications"
        end
        
        actions << "Monitor device for ongoing security threats" if actions.any?
        actions
      end

      private

      def calculate_weighted_factor_score(factors)
        total_weight = factors.sum { |factor| RISK_WEIGHTS[factor] || 5 }
        
        # Normalize to 0-100 scale (assuming max possible weight around 150)
        normalized_score = (total_weight.to_f / 150) * 100
        [normalized_score, 100].min
      end

      def apply_risk_amplification(base_score, factors)
        high_risk_factors = count_high_risk_factors(factors)
        
        # Amplify risk if multiple high-risk factors are present
        amplification_factor = case high_risk_factors
                              when 0..1
                                1.0
                              when 2..3
                                1.15
                              when 4..5
                                1.3
                              else
                                1.5
                              end
        
        base_score * amplification_factor
      end

      def count_high_risk_factors(factors)
        high_risk_patterns = %w[ROOT JAILBREAK FRIDA XPOSED MAGISK DEBUGGER]
        factors.count { |factor| high_risk_patterns.any? { |pattern| factor.include?(pattern) } }
      end

      def has_root_factors?(factors)
        factors.any? { |f| f.start_with?("ROOT_", "JAILBREAK_") }
      end

      def has_emulator_factors?(factors)
        factors.any? { |f| f.start_with?("EMULATOR_", "SIMULATOR_") }
      end

      def has_hooking_factors?(factors)
        hooking_patterns = %w[FRIDA XPOSED MAGISK SUBSTRATE DEBUGGER]
        factors.any? { |f| hooking_patterns.any? { |pattern| f.include?(pattern) } }
      end

      def has_network_factors?(factors)
        factors.any? { |f| f.include?("TLS_") || f.include?("MITM_") || f.include?("CA_") }
      end
    end
  end
end
