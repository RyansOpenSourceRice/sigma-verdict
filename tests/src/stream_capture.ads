with Sigma_Verdict.Correlation_Spec;
with Sigma_Verdict.Defaults;

package Stream_Capture is
   Det_Count  : Natural := 0;
   Corr_Count : Natural := 0;

   procedure On_Det (Rule : Sigma_Verdict.Defaults.Engine.Compiled_Rule);
   procedure On_Corr (Spec : Sigma_Verdict.Correlation_Spec.Spec);
end Stream_Capture;
