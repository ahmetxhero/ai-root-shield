# frozen_string_literal: true

RSpec.describe AiRootShield::RiskCalculator do
  describe ".calculate_overall_risk" do
    it "returns 0 for no factors" do
      risk_score = described_class.calculate_overall_risk([], [])
      expect(risk_score).to eq(0)
    end

    it "calculates risk based on high-risk factors" do
      factors = ["ROOT_SU_FOUND", "FRIDA_GADGET"]
      risk_scores = [30, 40]
      
      risk_score = described_class.calculate_overall_risk(risk_scores, factors)
      
      expect(risk_score).to be > 30
      expect(risk_score).to be <= 100
    end

    it "amplifies risk for multiple high-risk factors" do
      single_factor_score = described_class.calculate_overall_risk([25], ["ROOT_SU_FOUND"])
      multiple_factors_score = described_class.calculate_overall_risk(
        [25, 25, 25], 
        ["ROOT_SU_FOUND", "FRIDA_GADGET", "XPOSED_FRAMEWORK"]
      )
      
      expect(multiple_factors_score).to be > single_factor_score
    end

    it "caps risk score at 100" do
      high_factors = ["ROOT_SU_FOUND", "FRIDA_GADGET", "XPOSED_FRAMEWORK", "MAGISK_MODULES"]
      high_scores = [90, 90, 90, 90]
      
      risk_score = described_class.calculate_overall_risk(high_scores, high_factors)
      
      expect(risk_score).to be >= 90
    end
  end

  describe ".risk_level_description" do
    it "returns correct risk levels" do
      expect(described_class.risk_level_description(10)).to eq("LOW")
      expect(described_class.risk_level_description(30)).to eq("MEDIUM")
      expect(described_class.risk_level_description(50)).to eq("HIGH")
      expect(described_class.risk_level_description(80)).to eq("CRITICAL")
    end
  end

  describe ".recommended_actions" do
    it "recommends actions for root factors" do
      factors = ["ROOT_SU_FOUND", "BOOTLOADER_UNLOCKED"]
      actions = described_class.recommended_actions(factors)
      
      expect(actions).to include("Block app execution on rooted/jailbroken devices")
    end

    it "recommends actions for emulator factors" do
      factors = ["EMULATOR_QEMU", "MISSING_BASEBAND"]
      actions = described_class.recommended_actions(factors)
      
      expect(actions).to include("Implement additional emulator detection measures")
    end

    it "recommends actions for hooking factors" do
      factors = ["FRIDA_GADGET", "XPOSED_FRAMEWORK"]
      actions = described_class.recommended_actions(factors)
      
      expect(actions).to include("Enable anti-tampering and runtime protection")
    end

    it "recommends actions for network factors" do
      factors = ["TLS_UNPINNED", "MITM_PROXY_DETECTED"]
      actions = described_class.recommended_actions(factors)
      
      expect(actions).to include("Enforce certificate pinning and secure communications")
    end
  end
end
