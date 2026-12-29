# Resolve configuration inputs in their consuming context

A runner configuration describes its test inventory, transformations, and
inputs. Build and HTML hooks can be deferred. Dev-server registration is
validated separately because constructing the server can invoke its hooks.
Analyze selected static expressions without executing the configuration. Keep
validated configuration modules as file inputs, carry imported runtime
helpers and setup files through the ordinary dependency graph, and apply
test-body effects to executable test inputs. When an expression can change
the runner's inventory, runtime aliases, or transforms and its value is
unproven, report incomplete analysis.

A shared module can be compiled under multiple projects or loaded by multiple
runner configurations. An alias or public asset then belongs to the imports
of that consumer. Add graph nodes for contextual edges so changes in one
consumer's alias target do not invalidate the other consumer. Keep tracked
workspace resources in the graph and allow unresolved generated declarations
to stay outside the runtime graph.
