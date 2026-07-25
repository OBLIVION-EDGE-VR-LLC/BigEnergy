
class ConfidenceScorerV2:
    """
    Updated confidence scorer trained on 40 real double-free/UAF exploits.
    Uses multi-stage geometric mean aggregation.
    """
    
    def __init__(self):
        self.stage_confidences = {
            'information_leak': 0.75,
            'memory_corruption': 0.85,
            'code_execution': 0.85,
            'post_exploitation': 0.90,
        }
    
    def score_finding(self, finding):
        """
        Calculate confidence score for a finding based on exploit stages.
        
        Args:
            finding: VulnerabilityContext object
            
        Returns:
            float: Confidence score 0-100
        """
        
        if not finding.exploit_chain or len(finding.exploit_chain) == 0:
            # No exploit chain known - conservative estimate
            return 50.0
        
        # Identify which stages are present
        stages = []
        chain_str = str(finding.exploit_chain).lower()
        
        if any(x in chain_str for x in ['leak', 'format string', 'uaf', 'info disclosure']):
            stages.append(self.stage_confidences['information_leak'])
        
        if any(x in chain_str for x in ['overflow', 'corruption', 'double free', 'heap spray']):
            stages.append(self.stage_confidences['memory_corruption'])
        
        if any(x in chain_str for x in ['rop', 'syscall', 'gadget', 'code execution']):
            stages.append(self.stage_confidences['code_execution'])
        
        if any(x in chain_str for x in ['shell', 'persistence', 'backdoor', 'post-exploit']):
            stages.append(self.stage_confidences['post_exploitation'])
        
        # Calculate geometric mean
        if not stages:
            return 50.0
        
        product = 1.0
        for conf in stages:
            product *= conf
        
        aggregate = (product ** (1.0 / len(stages))) * 100
        
        # Clamp to 0-100
        return max(0, min(100, aggregate))
    
    def score_finding_multi_stage(self, info_leak_conf=0, corruption_conf=0, 
                                 execution_conf=0, persistence_conf=0):
        """
        Calculate confidence from individual stage scores.
        
        Args:
            info_leak_conf: Information leak confidence (0-100)
            corruption_conf: Memory corruption confidence (0-100)
            execution_conf: Code execution confidence (0-100)
            persistence_conf: Post-exploitation confidence (0-100)
            
        Returns:
            float: Aggregate confidence (0-100)
        """
        
        stages = []
        if info_leak_conf > 0:
            stages.append(info_leak_conf / 100.0)
        if corruption_conf > 0:
            stages.append(corruption_conf / 100.0)
        if execution_conf > 0:
            stages.append(execution_conf / 100.0)
        if persistence_conf > 0:
            stages.append(persistence_conf / 100.0)
        
        if not stages:
            return 0.0
        
        product = 1.0
        for conf in stages:
            product *= conf
        
        aggregate = (product ** (1.0 / len(stages))) * 100
        return max(0, min(100, aggregate))
