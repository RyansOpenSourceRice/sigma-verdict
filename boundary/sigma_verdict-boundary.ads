--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  Boundary: loads a Sigma YAML rule into an Engine.Compiled_Rule.
--
--  The YAML parse itself (adayıml, SPARK off) is outside the proof;
--  this package's job is to translate the parsed event stream into
--  core AST values WITHOUT silent loss: over-long strings, unknown
--  modifiers, unknown condition keywords and empty rules all become
--  explicit Load_Error values, never truncated or defaulted data.
--  Integer fields use Integer; magnitudes outside Integer'Range are
--  rejected here, never wrapped in the core.

with Sigma_Verdict.Correlation_Spec;
with Sigma_Verdict.Defaults;
with Sigma_Verdict.Limits;

package Sigma_Verdict.Boundary with SPARK_Mode => Off is

   package E renames Sigma_Verdict.Defaults.Engine;

   type Load_Error is
     (Load_Ok,
      Load_YAML_Error,
      Load_Too_Long,
      Load_Too_Many_Selections,
      Load_Too_Many_Fields,
      Load_Too_Many_Values,
      Load_Too_Many_Nodes,
      Load_Too_Many_Modifiers,
         Load_Unknown_Modifier,
       Load_Unknown_Condition,
         Load_Unresolved_Condition,
         Load_Duplicate_Selection,
         Load_Bad_Integer,
         Load_Bad_Value,
         Load_Bad_Metadata,
         Load_Missing_Field,
         Load_Unsupported_Chain,
         Load_Unsupported_Pattern,
        Load_Empty_Rule,
        Load_Unsupported_Correlation,
        Load_Bad_Correlation,
        Load_Empty_Correlation,
        Load_Too_Many_Rules,
        Load_Too_Many_Documents,
        Load_Internal);

   --  Parse one Sigma rule document (UTF-8 YAML text) into Compiled_Rule.
   --  Required title/logsource/detection are validated; id/status/
   --  license are shape-checked; other metadata is accepted and
   --  ignored. Condition references and modifier chains are resolved
   --  at load (P6). Detail is the 1-based byte offset when known.
   procedure Load_Detection
     (YAML_Text : String;
      Rule      : out E.Compiled_Rule;
      Error     : out Load_Error;
      Detail    : out Natural);
   --  Detail carries the 1-based byte offset of the failure when known,
   --  else 0. Rule is Empty_Rule unless Error = Load_Ok.

   --  Parse a Sigma timeframe (`30s`, `5m`, `1h`, `1d`, `2w`) into
   --  seconds (P5 window ticks). Ok = False for an empty value, a
   --  missing/unknown suffix, a non-digit, a zero span or overflow.
   procedure Parse_Timeframe
     (Text : String; Ticks : out Natural; Ok : out Boolean);

   --  Parse a Sigma correlation document (`correlation:` section)
   --  into a P7 specification. Rule references are kept as text;
   --  callers resolve them with Correlation_Spec.Resolve against
   --  their own name/id catalog. `aliases`, metric correlation types
   --  and multi-field value_count are carried in the spec.
   procedure Load_Correlation
     (YAML_Text : String;
      Spec      : out Correlation_Spec.Spec;
      Error     : out Load_Error;
      Detail    : out Natural);

   Max_Documents : constant := Limits.Default_Correlation_Documents;

   type Detection_Handler is access procedure (Rule : E.Compiled_Rule);
   type Correlation_Handler is
     access procedure (Spec : Correlation_Spec.Spec);

   --  Load a YAML stream of one or more `---`-separated documents.
   --  Documents with a `correlation:` section go to On_Correlation;
   --  the rest must be complete detection rules and go to
   --  On_Detection. Count is the number of documents delivered.
   --  Handlers may be null to count/validate only. On the first
   --  failure, Error/Detail describe it and later documents are not
   --  delivered; Detail is an absolute byte offset in YAML_Text.
   procedure Load_Stream
     (YAML_Text     : String;
      On_Detection  : Detection_Handler := null;
      On_Correlation : Correlation_Handler := null;
      Count         : out Natural;
      Error         : out Load_Error;
      Detail        : out Natural);

end Sigma_Verdict.Boundary;
