--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  Recommended capacity defaults for Sigma_Verdict.Engine instantiations.
--
--  Rationale: static, stack-resident tables keep the SPARK Silver proof
--  tractable (no heap, no pointers) and make worst-case memory use
--  obvious. Sizes follow the norms established in shacl-ada
--  (Terms.Max_Text_Length 512, Shapes.Max_Shapes 64,
--  Max_Constraints_Per_Shape 16, Eval Max_Violations) and
--  pcapng-in-ada (Max_Comment_Len 512, Max_Name_Len 256):
--  pick the smallest bound that fits the production shape, and let the
--  generic formals grow it per deployment. Overflow is always reported
--  (Too_Complex / Ok = False), never silent truncation.

package Sigma_Verdict.Limits with SPARK_Mode is

   --  Field names such as "EventID" or "CommandLine".
   Default_Field_Length : constant := 128;

   --  Expected scalar values inside a rule (e.g. 'whoami').
   Default_Value_Length : constant := 512;

   --  Event-side values (e.g. a full Windows command line).
   Default_Event_Value_Length : constant := 4096;

   --  List values per field, e.g. CommandLine|contains: ['a', 'b'].
   Default_Values_Per_Sel : constant := 16;

   --  Field constraints ANDed inside one selection.
   Default_Fields_Per_Sel : constant := 4;

   --  Named selections per rule (detection map entries).
   Default_Selections : constant := 16;

   --  Fields carried by one event under test.
   Default_Event_Fields : constant := 16;

   --  Nodes of one compiled condition tree.
   Default_Condition_Nodes : constant := 32;

   --  Modifier chain length per field, e.g. |windash|contains is 2.
   Default_Modifiers_Per_Field : constant := 4;

    --  Raw pattern text kept for Phase 2 matchers (re/wildcard).
    Default_Pattern_Length : constant := 256;

    --  Compiled NFA bytecode per pattern (P3a). One atom compiles to
    --  at most a split (5 bytes) plus its body; {n,m} expansion is
    --  cut off by the compiler budget, so 8x text length covers
    --  every compilable pattern. Sized for the list case: sixteen
    --  full programs must still fit a default 8 MB stack beside the
    --  rule, which a state-record table (16+ bytes per state) cannot.
    Default_Pattern_Code : constant := 8 * Default_Pattern_Length;

   --  Derived value views (P1b): the widest derivation is UTF-16 with
   --  BOM over a full-length value (2 bytes per byte plus 2 BOM bytes).
   Default_View_Length : constant := 2 * Default_Value_Length + 2;

   --  Placeholder names mapped per Evaluate call (`expand`, P3b).
   Default_Placeholders : constant := 8;

   --  Values per placeholder name (matched as OR alternatives).
   Default_Placeholder_Values : constant := 8;

   --  Retained observations per correlation group window (P5).
   Default_Correlation_Events : constant := 256;

   --  Field value kept per observation in a value_count window (P5).
   Default_Correlation_Value_Length : constant := 256;

   --  Distinct rule/event types in a temporal correlation (P5).
   Default_Correlation_Rules : constant := 16;

   --  Concurrent group keys tracked by a correlation caller (P5).
   Default_Correlation_Groups : constant := 64;

   --  Group-by fields in one correlation rule (P5).
   Default_Correlation_Group_Fields : constant := 8;

   --  Identifiers in a caller-supplied rule-reference catalog (P5).
   Default_Correlation_Catalog : constant := 64;

   --  Correlation field aliases (`aliases:`) per rule (P7).
   Default_Correlation_Aliases : constant := 8;

   --  YAML documents accepted by one stream load (P7).
   Default_Correlation_Documents : constant := 32;

end Sigma_Verdict.Limits;
