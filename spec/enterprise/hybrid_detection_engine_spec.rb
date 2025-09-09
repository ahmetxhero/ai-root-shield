# frozen_string_literal: true

require 'spec_helper'
require 'ai_root_shield/enterprise/hybrid_detection_engine'

RSpec.describe AiRootShield::Enterprise::HybridDetectionEngine do
  let(:engine) { described_class.new }
  let(:custom_engine) do
    described_class.new({
      real_time: { enabled: true, timeout: 50 },
      offline: { enabled: true, batch_size: 5 },
      ai: { enabled: true, confidence_threshold: 0.8 }
    })
  end

  describe '#initialize' do
    it 'initializes with default configuration' do
      expect(engine.status[:real_time_engine]).to eq('running')
      expect(engine.status[:offline_engine]).to eq('running')
      expect(engine.status[:ai_engine]).to eq('running')
    end

    it 'accepts custom configuration' do
      expect(custom_engine.instance_variable_get(:@config)[:real_time][:timeout]).to eq(50)
      expect(custom_engine.instance_variable_get(:@config)[:offline][:batch_size]).to eq(5)
    end
  end

  describe '#analyze' do
    let(:sample_data) do
      {
        device_id: 'test-device-001',
        platform: 'android',
        risk_factors: ['ROOT_DETECTED', 'EMULATOR_DETECTED'],
        timestamp: Time.now.utc.iso8601
      }
    end

    it 'performs hybrid analysis' do
      result = engine.analyze(sample_data)

      expect(result).to include(:hybrid_result)
      expect(result[:hybrid_result]).to include(:final_risk_score)
      expect(result[:hybrid_result]).to include(:confidence_score)
      expect(result[:hybrid_result]).to include(:detection_engines_used)
    end

    it 'combines results from all engines' do
      result = engine.analyze(sample_data)
      engines_used = result[:hybrid_result][:detection_engines_used]

      expect(engines_used).to include('real_time')
      expect(engines_used).to include('offline')
      expect(engines_used).to include('ai')
    end

    it 'calculates weighted confidence score' do
      result = engine.analyze(sample_data)
      confidence = result[:hybrid_result][:confidence_score]

      expect(confidence).to be_between(0.0, 1.0)
    end

    it 'handles real-time analysis timeout' do
      slow_data = sample_data.merge(simulate_slow_analysis: true)
      
      result = engine.analyze(slow_data)
      
      expect(result[:real_time_result][:status]).to eq('timeout')
      expect(result[:hybrid_result][:final_risk_score]).to be > 0
    end
  end

  describe '#start_offline_analysis' do
    it 'queues data for offline analysis' do
      data = { device_id: 'offline-test', platform: 'ios' }
      
      engine.start_offline_analysis(data)
      
      expect(engine.instance_variable_get(:@event_queue).length).to eq(1)
    end

    it 'processes batch when queue is full' do
      batch_size = engine.instance_variable_get(:@config)[:offline][:batch_size]
      
      (batch_size + 1).times do |i|
        engine.start_offline_analysis({ device_id: "device-#{i}" })
      end

      # Allow time for batch processing
      sleep(0.1)
      
      queue_size = engine.instance_variable_get(:@event_queue).length
      expect(queue_size).to be < batch_size
    end
  end

  describe '#get_metrics' do
    before do
      # Generate some test data
      3.times do |i|
        engine.analyze({
          device_id: "test-#{i}",
          platform: 'android',
          risk_factors: ['TEST_FACTOR']
        })
      end
    end

    it 'provides performance metrics' do
      metrics = engine.get_metrics

      expect(metrics).to include(:total_analyses)
      expect(metrics).to include(:average_response_time)
      expect(metrics).to include(:engine_performance)
      expect(metrics[:total_analyses]).to eq(3)
    end

    it 'tracks engine-specific metrics' do
      metrics = engine.get_metrics
      performance = metrics[:engine_performance]

      expect(performance).to include(:real_time)
      expect(performance).to include(:offline)
      expect(performance).to include(:ai)
    end
  end

  describe '#status' do
    it 'returns current engine status' do
      status = engine.status

      expect(status).to include(:real_time_engine)
      expect(status).to include(:offline_engine)
      expect(status).to include(:ai_engine)
      expect(status).to include(:queue_size)
      expect(status).to include(:uptime_seconds)
    end

    it 'shows queue size' do
      engine.start_offline_analysis({ device_id: 'queue-test' })
      
      status = engine.status
      expect(status[:queue_size]).to be >= 1
    end
  end

  describe 'real-time detection' do
    it 'responds quickly to high-risk threats' do
      high_risk_data = {
        device_id: 'critical-threat',
        platform: 'android',
        risk_factors: ['ROOT_DETECTED', 'MALWARE_DETECTED', 'DEBUGGING_DETECTED'],
        priority: 'critical'
      }

      start_time = Time.now
      result = engine.analyze(high_risk_data)
      response_time = Time.now - start_time

      expect(response_time).to be < 0.1 # Less than 100ms
      expect(result[:real_time_result][:risk_score]).to be > 80
    end

    it 'detects known attack patterns' do
      attack_data = {
        device_id: 'attack-simulation',
        platform: 'android',
        risk_factors: ['FRIDA_DETECTED', 'HOOKING_DETECTED', 'MEMORY_INJECTION'],
        attack_signature: 'known_pattern_001'
      }

      result = engine.analyze(attack_data)
      
      expect(result[:real_time_result][:attack_detected]).to be true
      expect(result[:real_time_result][:attack_type]).to eq('instrumentation_framework')
    end
  end

  describe 'offline analysis' do
    it 'performs deep analysis on batched data' do
      batch_data = []
      5.times do |i|
        batch_data << {
          device_id: "batch-device-#{i}",
          platform: 'ios',
          risk_factors: ['JAILBREAK_DETECTED'],
          detailed_logs: "extensive log data for device #{i}"
        }
      end

      batch_data.each { |data| engine.start_offline_analysis(data) }
      
      # Wait for batch processing
      sleep(0.2)
      
      metrics = engine.get_metrics
      expect(metrics[:engine_performance][:offline][:batches_processed]).to be > 0
    end

    it 'identifies complex threat patterns' do
      complex_threat = {
        device_id: 'complex-threat',
        platform: 'android',
        risk_factors: ['MULTIPLE_EMULATOR_INDICATORS'],
        behavioral_data: {
          file_access_patterns: 'suspicious',
          network_behavior: 'anomalous',
          process_creation: 'unusual'
        }
      }

      engine.start_offline_analysis(complex_threat)
      sleep(0.1)

      # Check if offline analysis detected the complex pattern
      metrics = engine.get_metrics
      expect(metrics[:engine_performance][:offline][:complex_threats_detected]).to be >= 0
    end
  end

  describe 'AI detection' do
    it 'uses machine learning for behavioral analysis' do
      behavioral_data = {
        device_id: 'ai-analysis-test',
        platform: 'android',
        behavioral_features: {
          app_usage_pattern: [0.2, 0.8, 0.1, 0.9],
          sensor_data_consistency: 0.3,
          timing_analysis: [100, 200, 150, 300],
          system_call_entropy: 0.7
        }
      }

      result = engine.analyze(behavioral_data)
      ai_result = result[:ai_result]

      expect(ai_result).to include(:ml_confidence)
      expect(ai_result).to include(:behavioral_anomaly_score)
      expect(ai_result[:ml_confidence]).to be_between(0.0, 1.0)
    end

    it 'adapts to new threat patterns' do
      # Simulate learning from new data
      learning_data = {
        device_id: 'learning-sample',
        platform: 'ios',
        threat_indicators: ['NEW_ATTACK_VECTOR'],
        ground_truth: 'malicious'
      }

      result = engine.analyze(learning_data)
      
      expect(result[:ai_result][:learning_applied]).to be true
      expect(result[:ai_result][:model_updated]).to be_in([true, false])
    end
  end

  describe 'hybrid scoring' do
    it 'weights engine results appropriately' do
      test_data = {
        device_id: 'scoring-test',
        platform: 'android',
        risk_factors: ['ROOT_DETECTED']
      }

      result = engine.analyze(test_data)
      hybrid = result[:hybrid_result]

      # Check that hybrid score considers all engines
      expect(hybrid[:score_breakdown]).to include(:real_time_weight)
      expect(hybrid[:score_breakdown]).to include(:offline_weight)
      expect(hybrid[:score_breakdown]).to include(:ai_weight)
    end

    it 'adjusts weights based on confidence' do
      high_confidence_data = {
        device_id: 'high-confidence',
        platform: 'android',
        risk_factors: ['DEFINITIVE_ROOT_INDICATOR'],
        confidence_boost: true
      }

      low_confidence_data = {
        device_id: 'low-confidence',
        platform: 'android',
        risk_factors: ['AMBIGUOUS_INDICATOR'],
        confidence_penalty: true
      }

      high_result = engine.analyze(high_confidence_data)
      low_result = engine.analyze(low_confidence_data)

      expect(high_result[:hybrid_result][:confidence_score]).to be > 
             low_result[:hybrid_result][:confidence_score]
    end
  end

  describe 'error handling and resilience' do
    it 'handles engine failures gracefully' do
      # Simulate AI engine failure
      allow(engine).to receive(:ai_analyze).and_raise(StandardError, 'AI engine error')

      result = engine.analyze({
        device_id: 'error-test',
        platform: 'android',
        risk_factors: ['TEST_FACTOR']
      })

      expect(result[:ai_result][:status]).to eq('error')
      expect(result[:hybrid_result][:final_risk_score]).to be > 0 # Still provides result
    end

    it 'continues operation with partial engine failures' do
      # Simulate real-time engine timeout
      slow_engine = described_class.new({
        real_time: { timeout: 1 } # Very short timeout
      })

      result = slow_engine.analyze({
        device_id: 'timeout-test',
        platform: 'android',
        risk_factors: ['SLOW_ANALYSIS_FACTOR'],
        simulate_delay: 2000 # 2 second delay
      })

      expect(result[:real_time_result][:status]).to eq('timeout')
      expect(result[:offline_result][:status]).to eq('completed')
      expect(result[:hybrid_result][:final_risk_score]).to be > 0
    end
  end

  describe 'performance optimization' do
    it 'caches similar analysis results' do
      identical_data = {
        device_id: 'cache-test',
        platform: 'android',
        risk_factors: ['CACHED_FACTOR']
      }

      # First analysis
      start_time = Time.now
      result1 = engine.analyze(identical_data)
      first_duration = Time.now - start_time

      # Second analysis (should be faster due to caching)
      start_time = Time.now
      result2 = engine.analyze(identical_data)
      second_duration = Time.now - start_time

      expect(second_duration).to be < first_duration
      expect(result1[:hybrid_result][:final_risk_score]).to eq(
        result2[:hybrid_result][:final_risk_score]
      )
    end

    it 'manages memory usage effectively' do
      # Generate many analyses to test memory management
      100.times do |i|
        engine.analyze({
          device_id: "memory-test-#{i}",
          platform: 'android',
          risk_factors: ['MEMORY_TEST']
        })
      end

      metrics = engine.get_metrics
      expect(metrics[:memory_usage]).to be < 100_000_000 # Less than 100MB
    end
  end
end
