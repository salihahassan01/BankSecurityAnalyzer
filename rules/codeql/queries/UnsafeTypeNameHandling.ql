/**
 * @name Newtonsoft.Json TypeNameHandling enabled for deserialization
 * @description JsonSerializerSettings with TypeNameHandling other than None are used to
 *              deserialize data. The JSON can then name any .NET type in a "$type" property,
 *              which leads to remote code execution with a suitable gadget class.
 * @kind problem
 * @problem.severity error
 * @security-severity 9.8
 * @precision high
 * @id demobank/cs/unsafe-typenamehandling
 * @tags security
 *       external/cwe/cwe-502
 */

/*
 * BAD:   JsonConvert.DeserializeObject<List<Item>>(body, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
 * GOOD:  TypeNameHandling.None (the default), or System.Text.Json; if polymorphism is needed,
 *        a custom ISerializationBinder that allow-lists known types.
 */

import csharp

class UnsafeTypeNameHandlingSetting extends AssignableDefinition {
  UnsafeTypeNameHandlingSetting() {
    this.getTarget().(Property).hasFullyQualifiedName("Newtonsoft.Json", "JsonSerializerSettings", "TypeNameHandling") and
    not this.getSource().(MemberConstantAccess).getTarget().getUndecoratedName() = "None" and
    not this.getSource().getValue() = "0"
  }

  /** Gets the settings object being configured. */
  Expr getSettingsObject() {
    // new JsonSerializerSettings { TypeNameHandling = ... }
    exists(ObjectCreation oc | this.getExpr() = oc.getInitializer().getAChild() and result = oc)
    or
    // settings.TypeNameHandling = ...
    result = this.getTargetAccess().(PropertyAccess).getQualifier()
  }
}

/** Holds if the settings object is passed to some Newtonsoft deserialization API. */
module SettingsToDeserializeConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() = any(UnsafeTypeNameHandlingSetting s).getSettingsObject() }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall mc |
      mc.getTarget().getDeclaringType().hasFullyQualifiedName("Newtonsoft.Json", ["JsonConvert", "JsonSerializer"]) and
      mc.getTarget().getUndecoratedName().regexpMatch("DeserializeObject|Create|CreateDefault|PopulateObject") and
      n.asExpr() = mc.getAnArgument()
    )
  }
}

module SettingsFlow = DataFlow::Global<SettingsToDeserializeConfig>;

from UnsafeTypeNameHandlingSetting s, DataFlow::Node src
where
  src.asExpr() = s.getSettingsObject() and
  SettingsFlow::flow(src, _)
select s.getSource(), "TypeNameHandling is enabled on settings used for deserialization; untrusted JSON can instantiate arbitrary types."
