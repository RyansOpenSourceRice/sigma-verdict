package body Stream_Capture is

   procedure On_Det (Rule : Sigma_Verdict.Defaults.Engine.Compiled_Rule) is
      pragma Unreferenced (Rule);
   begin
      Det_Count := Det_Count + 1;
   end On_Det;

   procedure On_Corr (Spec : Sigma_Verdict.Correlation_Spec.Spec) is
      pragma Unreferenced (Spec);
   begin
      Corr_Count := Corr_Count + 1;
   end On_Corr;

end Stream_Capture;
