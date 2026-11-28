--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0

package body Sigma_Verdict.Threshold with SPARK_Mode is

   function Holds (C : Kind; Value : Natural; Limit : Natural)
      return Boolean
   is
   begin
      case C is
         when Cmp_GT =>
            return Value > Limit;
         when Cmp_GTE =>
            return Value >= Limit;
         when Cmp_LT =>
            return Value < Limit;
         when Cmp_LTE =>
            return Value <= Limit;
         when Cmp_EQ =>
            return Value = Limit;
         when Cmp_NEQ =>
            return Value /= Limit;
      end case;
   end Holds;

end Sigma_Verdict.Threshold;
