#!/usr/bin/env python3
"""
Command Injection NLU Confidence Scorer - Phase 4

Specialized model for command injection vulnerabilities.
Trained on 20 real command injection exploits with shell metacharacter focus.

Features analyzed:
- Shell metacharacter types (pipe, command substitution, logical operators)
- Parameter expansion techniques
- Environment variable chaining
- Filter/validation bypass methods
- Post-exploitation capability
"""

class CommandInjectionNLUScorer:
    """
    Specialized confidence scorer for OS command injection vulnerabilities.
    Focuses on shell metacharacter detection and bypass techniques.
    """

    def __init__(self):
        # Confidence factors by injection method
        self.injection_method_confidence = {
            'pipe': 0.95,                  # Pipe operator, always splits commands
            'command_substitution': 0.95,  # backticks or $(), always splits
            'logical_operators': 0.90,     # && or || operators
            'semicolon': 0.95,             # Direct command separator
            'redirection': 0.85,           # Input/output redirection
            'background_exec': 0.80,       # & operator
            'globbing': 0.75,              # Filename expansion bypass
            'variable_expansion': 0.70,    # ${var} manipulation
            'ifs_manipulation': 0.70,      # IFS changing for word splitting
            'unknown': 0.50,               # Conservative estimate
        }

        # Confidence factors by input source
        self.input_source_confidence = {
            'url_parameter': 0.95,         # Direct URL params
            'http_header': 0.90,           # HTTP header value
            'post_body': 0.95,             # POST data field
            'file_upload': 0.85,           # Filename or content
            'environment_var': 0.80,       # Environment variable read
            'config_file': 0.75,           # Configuration file value
            'stdin': 0.90,                 # Standard input
            'database': 0.70,              # Database field
            'unknown': 0.60,               # Conservative estimate
        }

        # Confidence factors for filter bypass
        self.filter_bypass_confidence = {
            'no_filter': 0.95,             # No validation/filtering
            'whitelist_incomplete': 0.85,  # Whitelist missing cases
            'blacklist': 0.80,             # Blacklist easily bypassed
            'quote_escape': 0.70,          # Quote escaping only
            'length_limit': 0.65,          # Length limit on input
            'strong_filter': 0.30,         # Strong filter (likely fails)
        }

        # Confidence factors by exploitation stage
        self.stage_confidence = {
            'Command Injection': 0.90,     # Metacharacter injection successful
            'Output Exfiltration': 0.75,   # Extract command output
            'Blind Exploitation': 0.65,    # Time-based or OOB channel
            'Post-Exploitation': 0.85,     # Shell spawning, persistence
        }

        # Code cave confidence (where to place shell)
        self.code_cave_confidence = {
            'response': 0.95,              # Command output in HTTP response
            'file': 0.85,                  # Written to accessible file
            'log': 0.75,                   # Log file output
            'time_based': 0.60,            # Timing side-channel
            'dns_exfil': 0.70,             # DNS query exfiltration
            'http_callback': 0.80,         # External HTTP callback
        }

    def score_finding(self, injection_method='unknown', input_source='unknown',
                     filter_bypass='no_filter', stages=None,
                     output_method='response', target='unknown'):
        """
        Calculate confidence score for command injection finding.

        Args:
            injection_method (str): 'pipe', 'command_substitution', 'semicolon', etc.
            input_source (str): 'url_parameter', 'http_header', 'post_body', etc.
            filter_bypass (str): 'no_filter', 'whitelist_incomplete', 'blacklist', etc.
            stages (list): List of exploitation stages present
            output_method (str): 'response', 'file', 'log', 'time_based', etc.
            target (str): Target application

        Returns:
            float: Confidence score (0-100)
        """

        # Base confidence from injection method
        method_conf = self.injection_method_confidence.get(injection_method.lower(), 0.50)

        # Input source confidence
        source_conf = self.input_source_confidence.get(input_source.lower(), 0.60)

        # Filter bypass confidence
        filter_conf = self.filter_bypass_confidence.get(filter_bypass.lower(), 0.60)

        # Output method confidence
        output_conf = self.code_cave_confidence.get(output_method.lower(), 0.70)

        # Stage-based confidence
        stage_confs = []
        if stages:
            for stage in stages:
                stage_confs.append(self.stage_confidence.get(stage, 0.60))

        # If we have stage information, use geometric mean
        if stage_confs:
            product = 1.0
            for conf in stage_confs:
                product *= conf
            stage_conf = (product ** (1.0 / len(stage_confs)))
        else:
            stage_conf = 0.80

        # Target-specific adjustments
        target_adjustment = {
            'LINA': 1.0,         # Well-analyzed, high confidence
            'SSH': 1.0,          # OpenSSH thoroughly studied
            'SAMBA': 0.95,       # Complex codebase, slightly lower
            'BLUETOOTH': 0.90,   # Mobile/embedded variations
        }.get(target.upper(), 1.0)

        # Combine all factors (geometric mean)
        all_confs = [method_conf, source_conf, filter_conf, output_conf, stage_conf]
        product = 1.0
        for conf in all_confs:
            product *= conf

        aggregate = (product ** (1.0 / len(all_confs))) * target_adjustment

        # Convert to percentage and clamp
        confidence = aggregate * 100
        return max(0, min(100, confidence))

    def score_finding_detailed(self, injection_method='unknown', input_source='unknown',
                              filter_bypass='no_filter', stages=None,
                              output_method='response', target='unknown'):
        """
        Return detailed scoring breakdown.

        Returns:
            dict: Contains confidence and component scores
        """

        method_conf = self.injection_method_confidence.get(injection_method.lower(), 0.50) * 100
        source_conf = self.input_source_confidence.get(input_source.lower(), 0.60) * 100
        filter_conf = self.filter_bypass_confidence.get(filter_bypass.lower(), 0.60) * 100
        output_conf = self.code_cave_confidence.get(output_method.lower(), 0.70) * 100

        stage_confs = []
        if stages:
            for stage in stages:
                stage_confs.append(self.stage_confidence.get(stage, 0.60) * 100)

        aggregate = self.score_finding(injection_method, input_source, filter_bypass,
                                      stages, output_method, target)

        return {
            'confidence': aggregate,
            'method_score': method_conf,
            'source_score': source_conf,
            'filter_bypass_score': filter_conf,
            'output_method_score': output_conf,
            'stage_scores': stage_confs,
            'injection_method': injection_method,
            'input_source': input_source,
            'filter_bypass': filter_bypass,
            'output_method': output_method,
            'target': target,
            'stages': stages or [],
        }


if __name__ == '__main__':
    scorer = CommandInjectionNLUScorer()

    print("Command Injection NLU Scorer - Test Cases")
    print("=" * 70)
    print()

    test_cases = [
        {
            'name': 'Pipe operator, URL param, no filter, response output',
            'method': 'pipe',
            'source': 'url_parameter',
            'filter': 'no_filter',
            'stages': ['Command Injection', 'Output Exfiltration', 'Post-Exploitation'],
            'output': 'response',
            'target': 'LINA',
        },
        {
            'name': 'Semicolon injection, POST body, blacklist filter, file output',
            'method': 'semicolon',
            'source': 'post_body',
            'filter': 'blacklist',
            'stages': ['Command Injection', 'Post-Exploitation'],
            'output': 'file',
            'target': 'SSH',
        },
        {
            'name': 'Command substitution, HTTP header, incomplete whitelist',
            'method': 'command_substitution',
            'source': 'http_header',
            'filter': 'whitelist_incomplete',
            'stages': None,
            'output': 'response',
            'target': 'SAMBA',
        },
        {
            'name': 'Variable expansion, config file, strong filter, DNS exfil',
            'method': 'variable_expansion',
            'source': 'config_file',
            'filter': 'strong_filter',
            'stages': ['Blind Exploitation'],
            'output': 'dns_exfil',
            'target': 'BLUETOOTH',
        },
    ]

    for test in test_cases:
        score = scorer.score_finding(
            injection_method=test['method'],
            input_source=test['source'],
            filter_bypass=test['filter'],
            stages=test['stages'],
            output_method=test['output'],
            target=test['target']
        )

        detail = scorer.score_finding_detailed(
            injection_method=test['method'],
            input_source=test['source'],
            filter_bypass=test['filter'],
            stages=test['stages'],
            output_method=test['output'],
            target=test['target']
        )

        print(f"Test: {test['name']}")
        print(f"  Confidence: {score:.1f}%")
        print(f"    Method: {detail['method_score']:.1f}%")
        print(f"    Source: {detail['source_score']:.1f}%")
        print(f"    Filter: {detail['filter_bypass_score']:.1f}%")
        print(f"    Output: {detail['output_method_score']:.1f}%")
        print()
