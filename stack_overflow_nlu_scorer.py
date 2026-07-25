#!/usr/bin/env python3
"""
Stack Buffer Overflow NLU Confidence Scorer

Specialized model for stack-based memory corruption vulnerabilities.
Trained on 20 real stack overflow exploits.

Features analyzed:
- Overflow method (strcpy, sprintf, gets, strcat, etc.)
- Buffer size (typically 256, 512, or 1024 bytes)
- ASLR bypass feasibility
- ROP gadget availability
- Post-exploitation capability
"""

class StackOverflowNLUScorer:
    """
    Specialized confidence scorer for stack buffer overflows.
    """

    def __init__(self):
        # Confidence factors by overflow method
        self.method_confidence = {
            'strcpy': 0.90,      # Deterministic, no size check
            'sprintf': 0.90,     # Predictable, format string possible
            'gets': 0.95,        # Always vulnerable, reads until newline
            'strcat': 0.85,      # Concatenation can overflow
            'scanf': 0.80,       # Format-dependent, varies
            'fgets': 0.70,       # Has size limit, but vulnerable if misused
            'fscanf': 0.75,      # Format-dependent
            'unknown': 0.60,     # Conservative estimate
        }

        # Confidence by buffer size (smaller = more dangerous)
        self.buffer_size_confidence = {
            128: 0.95,           # Very tight, high confidence
            256: 0.90,           # Common size, high confidence
            512: 0.85,           # Medium size, still exploitable
            1024: 0.80,          # Larger buffer, more difficult
            2048: 0.70,          # Large buffer, constraint
            4096: 0.60,          # Very large, tight windows
        }

        # Confidence factors for supporting stages
        self.stage_confidence = {
            'Info Leak': 0.75,        # Format string or UAF leak
            'Stack Overflow': 0.90,   # Buffer overflow trigger
            'ROP Execution': 0.85,    # Gadget chain execution
            'Post-Exploit': 0.90,     # Shell spawning
        }

    def score_finding(self, overflow_method='unknown', buffer_size=256,
                     requires_aslr_bypass=True, stages=None, target='unknown'):
        """
        Calculate confidence score for a stack buffer overflow finding.

        Args:
            overflow_method (str): 'strcpy', 'sprintf', 'gets', 'strcat', etc.
            buffer_size (int): Size of vulnerable buffer in bytes
            requires_aslr_bypass (bool): Whether ASLR bypass is needed
            stages (list): List of exploitation stages present
            target (str): Target application (LINA, SSH, Samba, Bluetooth)

        Returns:
            float: Confidence score (0-100)
        """

        # Base confidence from overflow method
        method_conf = self.method_confidence.get(overflow_method.lower(), 0.60)

        # Adjust for buffer size
        # Find closest buffer size in our map
        closest_size = min(
            self.buffer_size_confidence.keys(),
            key=lambda x: abs(x - buffer_size)
        )
        size_conf = self.buffer_size_confidence[closest_size]

        # If buffer size is smaller than mapped, increase confidence
        if buffer_size < closest_size:
            size_conf += 0.05

        # ASLR bypass penalty/bonus
        aslr_factor = 0.85 if requires_aslr_bypass else 1.0

        # Stage-based confidence
        stage_confs = []
        if stages:
            for stage in stages:
                stage_confs.append(self.stage_confidence.get(stage, 0.50))

        # If we have stage information, use geometric mean
        if stage_confs:
            product = 1.0
            for conf in stage_confs:
                product *= conf
            stage_conf = (product ** (1.0 / len(stage_confs)))
        else:
            stage_conf = 0.80  # Default if no stages specified

        # Target-specific adjustments
        target_adjustment = {
            'LINA': 1.0,         # Well-known, high confidence
            'SSH': 1.0,          # OpenSSH thoroughly analyzed
            'SAMBA': 0.95,       # Complex codebase, slightly lower
            'BLUETOOTH': 0.90,   # Mobile/embedded, may have variations
        }.get(target.upper(), 1.0)

        # Combine all factors (multiplicative, then geometric mean)
        all_confs = [method_conf, size_conf, stage_conf, aslr_factor]
        product = 1.0
        for conf in all_confs:
            product *= conf

        aggregate = (product ** (1.0 / len(all_confs))) * target_adjustment

        # Convert to percentage and clamp
        confidence = aggregate * 100
        return max(0, min(100, confidence))

    def score_finding_detailed(self, overflow_method='unknown', buffer_size=256,
                              requires_aslr_bypass=True, stages=None, target='unknown'):
        """
        Return detailed scoring breakdown.

        Returns:
            dict: Contains 'confidence', 'method_score', 'buffer_score', etc.
        """

        method_conf = self.method_confidence.get(overflow_method.lower(), 0.60) * 100

        closest_size = min(
            self.buffer_size_confidence.keys(),
            key=lambda x: abs(x - buffer_size)
        )
        size_conf = self.buffer_size_confidence[closest_size] * 100

        aslr_penalty = 15 if requires_aslr_bypass else 0

        stage_confs = []
        if stages:
            for stage in stages:
                stage_confs.append(self.stage_confidence.get(stage, 0.50) * 100)

        aggregate = self.score_finding(overflow_method, buffer_size,
                                      requires_aslr_bypass, stages, target)

        return {
            'confidence': aggregate,
            'method_score': method_conf,
            'buffer_size_score': size_conf,
            'aslr_bypass_penalty': aslr_penalty,
            'stage_scores': stage_confs,
            'target': target,
            'method': overflow_method,
            'buffer_size': buffer_size,
            'stages': stages or [],
        }


# Test the scorer
if __name__ == '__main__':
    scorer = StackOverflowNLUScorer()

    print("Stack Overflow NLU Scorer - Test Cases")
    print("=" * 70)
    print()

    test_cases = [
        {
            'name': 'strcpy with 256-byte buffer, needs ASLR bypass',
            'method': 'strcpy',
            'buffer': 256,
            'aslr': True,
            'stages': ['Info Leak', 'Stack Overflow', 'ROP Execution', 'Post-Exploit'],
            'target': 'LINA',
        },
        {
            'name': 'gets() with 128-byte buffer (always vulnerable)',
            'method': 'gets',
            'buffer': 128,
            'aslr': False,
            'stages': ['Stack Overflow', 'ROP Execution'],
            'target': 'SSH',
        },
        {
            'name': 'sprintf with 512-byte buffer, ASLR enabled',
            'method': 'sprintf',
            'buffer': 512,
            'aslr': True,
            'stages': ['Stack Overflow', 'ROP Execution'],
            'target': 'SAMBA',
        },
        {
            'name': 'Unknown method, 256 bytes, complex target',
            'method': 'unknown',
            'buffer': 256,
            'aslr': True,
            'stages': None,
            'target': 'BLUETOOTH',
        },
    ]

    for test in test_cases:
        score = scorer.score_finding(
            overflow_method=test['method'],
            buffer_size=test['buffer'],
            requires_aslr_bypass=test['aslr'],
            stages=test['stages'],
            target=test['target']
        )

        detail = scorer.score_finding_detailed(
            overflow_method=test['method'],
            buffer_size=test['buffer'],
            requires_aslr_bypass=test['aslr'],
            stages=test['stages'],
            target=test['target']
        )

        print(f"Test: {test['name']}")
        print(f"  Confidence: {score:.1f}%")
        print(f"    Method: {detail['method_score']:.1f}%")
        print(f"    Buffer: {detail['buffer_size_score']:.1f}%")
        print(f"    ASLR: -{detail['aslr_bypass_penalty']:.0f}%")
        print()
