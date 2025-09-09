# frozen_string_literal: true

require 'spec_helper'
require 'ai_root_shield/enterprise/policy_manager'

RSpec.describe AiRootShield::Enterprise::PolicyManager do
  let(:policy_manager) { described_class.new }
  let(:fintech_manager) { described_class.new(industry_type: 'fintech') }
  let(:healthcare_manager) { described_class.new(industry_type: 'healthcare') }
  let(:government_manager) { described_class.new(industry_type: 'government') }
  let(:corporate_manager) { described_class.new(industry_type: 'corporate') }

  describe '#initialize' do
    it 'initializes with default policy when no industry specified' do
      expect(policy_manager.current_policy).to be_a(Hash)
      expect(policy_manager.current_policy[:name]).to include('Policy')
    end

    it 'loads fintech policy correctly' do
      expect(fintech_manager.current_policy[:name]).to include('Fintech')
      expect(fintech_manager.current_policy[:compliance_frameworks]).to be_an(Array)
    end

    it 'loads healthcare policy correctly' do
      expect(healthcare_manager.current_policy[:name]).to include('Healthcare')
      expect(healthcare_manager.current_policy[:compliance_frameworks]).to be_an(Array)
    end

    it 'loads government policy correctly' do
      expect(government_manager.current_policy[:name]).to include('Government')
      expect(government_manager.current_policy[:compliance_frameworks]).to be_an(Array)
    end

    it 'loads corporate policy correctly' do
      expect(corporate_manager.current_policy[:name]).to include('Corporate')
      expect(corporate_manager.current_policy[:compliance_frameworks]).to be_an(Array)
    end
  end

  describe '#evaluate_compliance' do
    let(:clean_analysis) do
      {
        risk_score: 10,
        factors: ['MINOR_ISSUE'],
        platform: 'android',
        analysis_timestamp: Time.now.utc.iso8601
      }
    end

    let(:high_risk_analysis) do
      {
        risk_score: 85,
        factors: ['ROOT_DETECTED', 'EMULATOR_DETECTED', 'HOOKING_DETECTED'],
        platform: 'android',
        analysis_timestamp: Time.now.utc.iso8601
      }
    end

    context 'with fintech policy' do
      it 'passes compliance for clean device' do
        result = fintech_manager.evaluate_compliance(clean_analysis)
        
        expect(result[:compliant]).to be true
        expect(result[:risk_level]).to eq('LOW')
        expect(result[:violations]).to be_empty
      end

      it 'fails compliance for high-risk device' do
        result = fintech_manager.evaluate_compliance(high_risk_analysis)
        
        expect(result[:compliant]).to be false
        expect(result[:risk_level]).to eq('CRITICAL')
        expect(result[:violations]).not_to be_empty
        expect(result[:violations]).to include(
          hash_including(type: 'CRITICAL_RISK_THRESHOLD_EXCEEDED')
        )
      end

      it 'identifies PCI DSS violations' do
        pci_violation_analysis = {
          risk_score: 75,
          factors: ['ROOT_DETECTED', 'DEBUGGING_DETECTED'],
          platform: 'android',
          analysis_timestamp: Time.now.utc.iso8601
        }

        result = fintech_manager.evaluate_compliance(pci_violation_analysis)
        
        expect(result[:violations]).to include(
          hash_including(framework: 'PCI DSS')
        )
      end
    end

    context 'with healthcare policy' do
      it 'enforces stricter HIPAA requirements' do
        moderate_risk_analysis = {
          risk_score: 45,
          factors: ['EMULATOR_DETECTED'],
          platform: 'ios',
          analysis_timestamp: Time.now.utc.iso8601
        }

        result = healthcare_manager.evaluate_compliance(moderate_risk_analysis)
        
        expect(result[:compliant]).to be false
        expect(result[:violations]).to include(
          hash_including(framework: 'HIPAA')
        )
      end
    end

    context 'with government policy' do
      it 'enforces FISMA high security requirements' do
        fisma_analysis = {
          risk_score: 35,
          factors: ['TAMPERING_DETECTED'],
          platform: 'android',
          analysis_timestamp: Time.now.utc.iso8601
        }

        result = government_manager.evaluate_compliance(fisma_analysis)
        
        expect(result[:compliant]).to be false
        expect(result[:violations]).to include(
          hash_including(framework: 'FISMA')
        )
      end
    end
  end

  describe '#get_policy_requirements' do
    it 'returns fintech requirements' do
      requirements = fintech_manager.get_policy_requirements
      
      expect(requirements).to include(:risk_thresholds)
      expect(requirements).to include(:required_checks)
      expect(requirements).to include(:compliance_frameworks)
      expect(requirements[:risk_thresholds][:critical]).to eq(70)
    end

    it 'returns healthcare requirements with stricter thresholds' do
      requirements = healthcare_manager.get_policy_requirements
      
      expect(requirements[:risk_thresholds][:high]).to eq(40)
      expect(requirements[:risk_thresholds][:critical]).to eq(60)
    end
  end

  describe '#update_policy' do
    it 'updates policy configuration' do
      custom_config = {
        risk_thresholds: { critical: 90, high: 70, medium: 40, low: 20 }
      }

      policy_manager.update_policy(custom_config)
      
      expect(policy_manager.current_policy[:risk_thresholds][:critical]).to eq(90)
    end

    it 'validates policy configuration' do
      invalid_config = {
        risk_thresholds: { critical: 'invalid' }
      }

      expect {
        policy_manager.update_policy(invalid_config)
      }.to raise_error(ArgumentError, /Invalid risk threshold/)
    end
  end

  describe '#audit_log' do
    it 'logs policy events' do
      policy_manager.evaluate_compliance({
        risk_score: 25,
        factors: [],
        platform: 'android',
        analysis_timestamp: Time.now.utc.iso8601
      })

      logs = policy_manager.get_audit_logs
      expect(logs).not_to be_empty
      expect(logs.last).to include(:event_type, :timestamp, :details)
    end

    it 'includes compliance evaluation details in logs' do
      analysis = {
        risk_score: 80,
        factors: ['ROOT_DETECTED'],
        platform: 'android',
        analysis_timestamp: Time.now.utc.iso8601
      }

      fintech_manager.evaluate_compliance(analysis)
      logs = fintech_manager.get_audit_logs

      compliance_log = logs.find { |log| log[:event_type] == 'compliance_evaluation' }
      expect(compliance_log).not_to be_nil
      expect(compliance_log[:details][:compliant]).to be false
    end
  end

  describe '#policy_statistics' do
    before do
      # Generate some test evaluations
      5.times do |i|
        analysis = {
          risk_score: 20 + (i * 15),
          factors: i > 2 ? ['ROOT_DETECTED'] : [],
          platform: 'android',
          analysis_timestamp: Time.now.utc.iso8601
        }
        policy_manager.evaluate_compliance(analysis)
      end
    end

    it 'provides policy statistics' do
      stats = policy_manager.policy_statistics

      expect(stats).to include(:total_evaluations)
      expect(stats).to include(:compliance_rate)
      expect(stats).to include(:violation_breakdown)
      expect(stats[:total_evaluations]).to eq(5)
    end

    it 'calculates compliance rate correctly' do
      stats = policy_manager.policy_statistics
      
      # Should have some compliant and some non-compliant
      expect(stats[:compliance_rate]).to be_between(0.0, 1.0)
    end
  end

  describe 'industry-specific requirements' do
    context 'fintech policy' do
      it 'includes payment card industry requirements' do
        policy = fintech_manager.current_policy
        
        expect(policy[:required_checks]).to include('payment_security')
        expect(policy[:required_checks]).to include('financial_data_protection')
      end
    end

    context 'healthcare policy' do
      it 'includes patient data protection requirements' do
        policy = healthcare_manager.current_policy
        
        expect(policy[:required_checks]).to include('patient_data_protection')
        expect(policy[:required_checks]).to include('medical_device_security')
      end
    end

    context 'government policy' do
      it 'includes classified information protection' do
        policy = government_manager.current_policy
        
        expect(policy[:required_checks]).to include('classified_data_protection')
        expect(policy[:required_checks]).to include('government_device_compliance')
      end
    end
  end

  describe 'error handling' do
    it 'handles invalid industry type' do
      expect {
        described_class.new(industry_type: 'invalid_industry')
      }.to raise_error(ArgumentError, /Unknown industry type/)
    end

    it 'handles malformed analysis data' do
      invalid_analysis = { invalid: 'data' }
      
      expect {
        policy_manager.evaluate_compliance(invalid_analysis)
      }.to raise_error(ArgumentError, /Invalid analysis data/)
    end
  end
end
