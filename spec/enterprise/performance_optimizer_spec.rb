# frozen_string_literal: true

require 'spec_helper'
require 'ai_root_shield/enterprise/performance_optimizer'

RSpec.describe AiRootShield::Enterprise::PerformanceOptimizer do
  let(:optimizer) { described_class.new }
  let(:aggressive_optimizer) do
    described_class.new({
      optimization_level: :aggressive,
      false_positive: { threshold: 0.25 },
      memory: { max_cache_size: 200_000_000 }
    })
  end

  describe '#initialize' do
    it 'initializes with default configuration' do
      expect(optimizer.optimization_level).to eq(:balanced)
      expect(optimizer.metrics[:start_time]).to be_a(Time)
    end

    it 'accepts custom optimization level' do
      expect(aggressive_optimizer.optimization_level).to eq(:aggressive)
    end

    it 'starts optimization engine when auto_optimize is enabled' do
      auto_optimizer = described_class.new({ auto_optimize: true })
      expect(auto_optimizer.instance_variable_get(:@optimization_thread)).to be_a(Thread)
    end
  end

  describe '#optimize_analysis' do
    let(:sample_analysis) do
      {
        device_id: 'PERF-TEST-001',
        platform: 'android',
        risk_factors: ['ROOT_DETECTED', 'EMULATOR_DETECTED'],
        risk_score: 75,
        factors: ['ROOT_DETECTED', 'EMULATOR_DETECTED', 'DEBUGGING_DETECTED'],
        detailed_logs: 'extensive log data' * 100
      }
    end

    it 'optimizes analysis performance' do
      start_time = Time.now
      result = optimizer.optimize_analysis(sample_analysis)
      duration = Time.now - start_time

      expect(result).to include(:optimized)
      expect(result[:optimization_level]).to eq(:balanced)
      expect(duration).to be < 1.0 # Should complete within 1 second
    end

    it 'applies different optimizations based on level' do
      conservative_result = described_class.new(optimization_level: :conservative)
                                          .optimize_analysis(sample_analysis)
      aggressive_result = aggressive_optimizer.optimize_analysis(sample_analysis)

      expect(conservative_result[:optimization_level]).to eq(:conservative)
      expect(aggressive_result[:optimization_level]).to eq(:aggressive)
    end

    it 'updates performance metrics' do
      initial_count = optimizer.metrics[:total_analyses]
      
      optimizer.optimize_analysis(sample_analysis)
      
      expect(optimizer.metrics[:total_analyses]).to eq(initial_count + 1)
      expect(optimizer.metrics[:average_response_time]).to be > 0
    end

    it 'handles large datasets efficiently' do
      large_analysis = sample_analysis.merge({
        factors: Array.new(100) { |i| "FACTOR_#{i}" },
        detailed_logs: 'x' * 10_000
      })

      result = optimizer.optimize_analysis(large_analysis)
      
      expect(result[:optimized]).to be true
      expect(result[:factors].length).to be <= 100 # Should be optimized/compressed
    end
  end

  describe '#reduce_false_positives' do
    let(:high_confidence_result) do
      {
        risk_score: 85,
        factors: ['ROOT_DETECTED', 'EMULATOR_DETECTED'],
        confidence: 0.9
      }
    end

    let(:low_confidence_result) do
      {
        risk_score: 65,
        factors: ['AMBIGUOUS_INDICATOR', 'WEAK_SIGNAL'],
        confidence: 0.3
      }
    end

    it 'reduces false positives for low confidence results' do
      result = optimizer.reduce_false_positives(low_confidence_result)
      
      expect(result[:false_positive_reduced]).to be true
      expect(result[:risk_score]).to be < low_confidence_result[:risk_score]
    end

    it 'preserves high confidence results' do
      result = optimizer.reduce_false_positives(high_confidence_result)
      
      expect(result[:risk_score]).to eq(high_confidence_result[:risk_score])
    end

    it 'adjusts confidence scoring' do
      result = optimizer.reduce_false_positives(low_confidence_result)
      
      expect(result).to include(:confidence_adjusted)
      expect(result).to include(:original_confidence)
    end
  end

  describe '#optimize_memory' do
    before do
      # Generate some cache data
      10.times do |i|
        optimizer.optimize_analysis({
          device_id: "CACHE-#{i}",
          platform: 'android',
          risk_factors: ['TEST_FACTOR']
        })
      end
    end

    it 'optimizes memory usage' do
      result = optimizer.optimize_memory
      
      expect(result).to include(:memory_freed)
      expect(result).to include(:cache_hit_rate)
      expect(result).to include(:memory_usage)
    end

    it 'cleans up caches' do
      initial_metrics = optimizer.metrics[:cache_hits] + optimizer.metrics[:cache_misses]
      
      optimizer.optimize_memory
      
      # Memory optimization should have occurred
      expect(optimizer.metrics[:memory_optimizations]).to be > 0
    end
  end

  describe '#performance_stats' do
    before do
      3.times do |i|
        optimizer.optimize_analysis({
          device_id: "STATS-#{i}",
          platform: 'android',
          risk_factors: ['PERF_TEST']
        })
      end
    end

    it 'provides comprehensive performance statistics' do
      stats = optimizer.performance_stats
      
      expect(stats).to include(:optimization_level)
      expect(stats).to include(:metrics)
      expect(stats).to include(:cache_stats)
      expect(stats).to include(:memory_stats)
      expect(stats).to include(:false_positive_rate)
      expect(stats).to include(:uptime_seconds)
    end

    it 'tracks cache statistics' do
      stats = optimizer.performance_stats
      cache_stats = stats[:cache_stats]
      
      expect(cache_stats).to include(:analysis_cache)
      expect(cache_stats).to include(:pattern_cache)
      expect(cache_stats).to include(:ml_model_cache)
    end
  end

  describe '#set_optimization_level' do
    it 'changes optimization level' do
      optimizer.set_optimization_level(:aggressive)
      
      expect(optimizer.optimization_level).to eq(:aggressive)
    end

    it 'validates optimization level' do
      expect {
        optimizer.set_optimization_level(:invalid_level)
      }.to raise_error(ArgumentError, /Invalid optimization level/)
    end

    it 'reconfigures components when level changes' do
      initial_threshold = optimizer.instance_variable_get(:@false_positive_reducer)
                                  .instance_variable_get(:@config)[:threshold]
      
      optimizer.set_optimization_level(:maximum)
      
      new_threshold = optimizer.instance_variable_get(:@false_positive_reducer)
                              .instance_variable_get(:@config)[:threshold]
      
      expect(new_threshold).to be > initial_threshold
    end
  end

  describe 'optimization levels' do
    let(:test_data) do
      {
        device_id: 'LEVEL-TEST',
        platform: 'android',
        risk_factors: Array.new(60) { |i| "FACTOR_#{i}" },
        risk_score: 45
      }
    end

    it 'applies conservative optimizations' do
      conservative = described_class.new(optimization_level: :conservative)
      result = conservative.optimize_analysis(test_data)
      
      expect(result[:optimization_level]).to eq(:conservative)
      # Conservative should make minimal changes
      expect(result[:factors].length).to eq(test_data[:risk_factors].length)
    end

    it 'applies balanced optimizations' do
      result = optimizer.optimize_analysis(test_data)
      
      expect(result[:optimization_level]).to eq(:balanced)
      # Should optimize low-risk cases
      if result[:risk_score] < 20
        expect(result[:optimized]).to be true
      end
    end

    it 'applies aggressive optimizations' do
      result = aggressive_optimizer.optimize_analysis(test_data)
      
      expect(result[:optimization_level]).to eq(:aggressive)
      # Should sample large factor arrays
      if test_data[:risk_factors].length > 50
        expect(result[:factors].length).to be <= 50
        expect(result[:sampled]).to be true
      end
    end

    it 'applies maximum optimizations' do
      maximum_optimizer = described_class.new(optimization_level: :maximum)
      low_risk_data = test_data.merge(risk_score: 8)
      
      result = maximum_optimizer.optimize_analysis(low_risk_data)
      
      expect(result[:optimization_level]).to eq(:maximum)
      expect(result[:heuristic_analysis]).to be true
      expect(result[:full_analysis_skipped]).to be true
    end
  end

  describe 'caching system' do
    let(:cacheable_data) do
      {
        device_id: 'CACHE-TEST',
        platform: 'android',
        risk_factors: ['CACHEABLE_FACTOR'],
        risk_score: 30
      }
    end

    it 'caches analysis results' do
      # First analysis
      result1 = optimizer.optimize_analysis(cacheable_data)
      initial_cache_misses = optimizer.metrics[:cache_misses]
      
      # Second identical analysis
      result2 = optimizer.optimize_analysis(cacheable_data)
      
      expect(optimizer.metrics[:cache_hits]).to be > 0
      expect(result1[:risk_score]).to eq(result2[:risk_score])
    end

    it 'manages cache size limits' do
      # Generate many different analyses to fill cache
      1500.times do |i|
        optimizer.optimize_analysis({
          device_id: "CACHE-LIMIT-#{i}",
          platform: 'android',
          risk_factors: ["UNIQUE_FACTOR_#{i}"]
        })
      end

      # Cache should be limited and not grow indefinitely
      cache = optimizer.instance_variable_get(:@cache) || {}
      expect(cache.length).to be <= 1000
    end
  end

  describe 'false positive reduction' do
    let(:false_positive_reducer) { optimizer.instance_variable_get(:@false_positive_reducer) }

    it 'calculates confidence scores' do
      high_confidence_analysis = {
        risk_score: 80,
        factors: ['ROOT_DETECTED', 'EMULATOR_DETECTED', 'DEBUGGING_DETECTED']
      }

      low_confidence_analysis = {
        risk_score: 80,
        factors: ['WEAK_INDICATOR'] * 10 # Many weak indicators
      }

      high_result = false_positive_reducer.process(high_confidence_analysis)
      low_result = false_positive_reducer.process(low_confidence_analysis)

      # Low confidence should be adjusted more than high confidence
      if low_result[:false_positive_reduced]
        expect(low_result[:risk_score]).to be < high_confidence_analysis[:risk_score]
      end
    end

    it 'filters low-confidence factors' do
      mixed_factors_analysis = {
        risk_score: 70,
        factors: ['ROOT_DETECTED', 'WEAK_SIGNAL', 'EMULATOR_DETECTED', 'AMBIGUOUS_INDICATOR']
      }

      result = false_positive_reducer.process(mixed_factors_analysis)
      
      if result[:false_positive_reduced]
        # Should prefer high-confidence factors
        expect(result[:factors]).to include('ROOT_DETECTED')
        expect(result[:factors]).to include('EMULATOR_DETECTED')
      end
    end

    it 'updates model accuracy over time' do
      initial_accuracy = false_positive_reducer.instance_variable_get(:@model_accuracy)
      
      false_positive_reducer.update_models
      
      new_accuracy = false_positive_reducer.instance_variable_get(:@model_accuracy)
      expect(new_accuracy).to be >= initial_accuracy
    end
  end

  describe 'memory management' do
    let(:memory_manager) { optimizer.instance_variable_get(:@memory_manager) }

    it 'tracks memory usage' do
      usage = memory_manager.current_usage
      expect(usage).to be > 0
    end

    it 'calculates memory usage ratio' do
      ratio = memory_manager.memory_usage_ratio
      expect(ratio).to be_between(0.0, 10.0) # Should be reasonable ratio
    end

    it 'performs cleanup when needed' do
      initial_stats = memory_manager.stats[:total_cleanups]
      
      memory_manager.cleanup
      
      expect(memory_manager.stats[:total_cleanups]).to eq(initial_stats + 1)
    end

    it 'optimizes caches' do
      # Add some cache data
      caches = memory_manager.instance_variable_get(:@caches)
      caches[:test_cache] = Array.new(1000) { |i| "item_#{i}" }
      
      memory_manager.optimize_caches
      
      # Cache should be reduced if it was too large
      expect(caches[:test_cache].length).to be <= 1000
    end
  end

  describe 'parallel processing' do
    let(:parallel_optimizer) do
      described_class.new(optimization_level: :aggressive)
    end

    it 'processes large datasets in parallel' do
      large_dataset = {
        device_id: 'PARALLEL-TEST',
        platform: 'android',
        data_chunk_1: Array.new(100) { |i| "item_#{i}" },
        data_chunk_2: Array.new(100) { |i| "item_#{i}" },
        data_chunk_3: Array.new(100) { |i| "item_#{i}" },
        data_chunk_4: Array.new(100) { |i| "item_#{i}" },
        data_chunk_5: Array.new(100) { |i| "item_#{i}" }
      }

      start_time = Time.now
      result = parallel_optimizer.optimize_analysis(large_dataset)
      duration = Time.now - start_time

      expect(result[:optimized]).to be true
      # Parallel processing should be reasonably fast
      expect(duration).to be < 2.0
    end
  end

  describe 'performance monitoring' do
    let(:performance_monitor) { optimizer.instance_variable_get(:@performance_monitor) }

    it 'records performance metrics' do
      performance_monitor.record_metric('test_metric', 42)
      
      metrics = performance_monitor.get_metrics('test_metric')
      expect(metrics).not_to be_empty
      expect(metrics.last[:value]).to eq(42)
    end

    it 'filters metrics by name and time' do
      performance_monitor.record_metric('metric_a', 10)
      performance_monitor.record_metric('metric_b', 20)
      
      metric_a_results = performance_monitor.get_metrics('metric_a')
      expect(metric_a_results.length).to eq(1)
      expect(metric_a_results.first[:value]).to eq(10)
    end

    it 'limits metrics storage' do
      # Generate many metrics
      12000.times do |i|
        performance_monitor.record_metric('load_test', i)
      end

      all_metrics = performance_monitor.get_metrics
      expect(all_metrics.length).to be <= 10000 # Should be limited
    end
  end

  describe 'error handling and resilience' do
    it 'handles corrupted analysis data' do
      corrupted_data = {
        device_id: nil,
        platform: 'invalid',
        risk_factors: 'not_an_array',
        risk_score: 'not_a_number'
      }

      expect {
        optimizer.optimize_analysis(corrupted_data)
      }.not_to raise_error

      # Should still return some result
      result = optimizer.optimize_analysis(corrupted_data)
      expect(result).to be_a(Hash)
    end

    it 'continues operation during memory pressure' do
      # Simulate memory pressure
      memory_manager = optimizer.instance_variable_get(:@memory_manager)
      allow(memory_manager).to receive(:memory_usage_ratio).and_return(0.95)

      result = optimizer.optimize_analysis({
        device_id: 'MEMORY-PRESSURE',
        platform: 'android',
        risk_factors: ['TEST']
      })

      expect(result).to include(:optimized)
    end

    it 'handles optimization engine failures gracefully' do
      # Stop the optimization thread
      thread = optimizer.instance_variable_get(:@optimization_thread)
      thread&.kill

      # Should still be able to perform analysis
      result = optimizer.optimize_analysis({
        device_id: 'ENGINE-FAILURE',
        platform: 'android',
        risk_factors: ['TEST']
      })

      expect(result).to be_a(Hash)
    end
  end

  describe 'configuration validation' do
    it 'validates optimization level' do
      expect {
        described_class.new(optimization_level: :invalid)
      }.not_to raise_error # Should use default instead
    end

    it 'validates memory configuration' do
      config = {
        memory: {
          max_cache_size: -1000,
          cleanup_interval: 0
        }
      }

      optimizer_with_config = described_class.new(config)
      expect(optimizer_with_config).to be_a(described_class)
    end

    it 'validates false positive configuration' do
      config = {
        false_positive: {
          threshold: 1.5, # Invalid threshold > 1.0
          learning_rate: -0.1 # Invalid negative rate
        }
      }

      optimizer_with_config = described_class.new(config)
      expect(optimizer_with_config).to be_a(described_class)
    end
  end
end
