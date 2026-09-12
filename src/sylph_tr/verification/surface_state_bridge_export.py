"""Finite state-fact schemas from independently extracted compiler evidence."""


def build_state_fact_schemas(routes, rules, blocks, trace):
    def unsupported(reason):
        return {"status": "unsupported", "schemas": [], "diagnostics": [reason],
                "full_refinement_proved": False}

    if trace.get("status") != "exported_unchecked":
        return unsupported("state bridge requires a shared trace")
    schemas = []
    for route_index, route in enumerate(routes):
        if route["target_operation"] != "save":
            continue
        if route["step_id"] is None:
            return unsupported("initial state admission is not proved")
        matches = [(i, rule) for i, rule in enumerate(rules)
                   if rule["name"] == "Step_" + route["step_id"]]
        if len(matches) != 1:
            return unsupported("missing or ambiguous actual state-producing rule")
        rule_index, rule = matches[0]
        fact_index = route["actual_fact_path"][3]
        if fact_index >= len(rule["conclusions"]):
            return unsupported("missing actual state conclusion")
        fact = rule["conclusions"][fact_index]
        layout = route["source_layout"]
        if (fact["name"] != "State_" + route["state_id"]
                or fact["persistent"] != route["source_header"]["persistent"]
                or len(fact["arguments"]) != len(layout) + 1
                or fact["arguments"][0].get("kind") != "atom"):
            return unsupported("state fact header or arity disagrees with source schema")
        prefixes = [i for i, op in enumerate(trace["operations"])
                    if op["kind"] == "apply_rule" and op["rule_index"] == rule_index]
        if len(prefixes) != 1:
            return unsupported("ambiguous state-producing trace position")
        links = []
        for field in layout:
            if field["kind"] != "verified":
                continue
            producers = [op for block in blocks for op in block["target_instructions"]
                         if op["kind"] == "verifyBind" and op["slot"] == field["slot"]]
            if len(producers) != 1:
                return unsupported("verified state field lacks a unique typed signature producer")
            producer = producers[0]
            if (producer["message"].get("kind") != "ref"
                    or producer["public_key"].get("kind") != "registeredPublic"):
                return unsupported("unsupported verified state message or key relation")
            message_positions = [i for i, item in enumerate(layout)
                                 if item == {"kind": "message", "slot": producer["message"]["slot"]}]
            if len(message_positions) != 1:
                return unsupported("verified transcript has no unique message field in state")
            links.append({"slot": field["slot"], "message_index": message_positions[0],
                          "key": list(producer["public_key"]["key"])})
        schemas.append({"route_index": route_index, "rule_index": rule_index,
                        "prefix_length": prefixes[0], "conclusion_index": fact_index,
                        "symbol": fact["symbol_slot"], "owner_atom": fact["arguments"][0]["slot"],
                        "header": dict(route["source_header"]), "layout": list(layout),
                        "verified_links": links, "actual_fact_path": list(route["actual_fact_path"])})
    if not schemas:
        return unsupported("no supported state-producing operation")
    return {"status": "exported_unchecked", "schemas": schemas, "diagnostics": [],
            "full_refinement_proved": False,
            "boundary": "Finite ground state projection; schema extraction, access policy, session freshness, "
                        "initial admission, state selection and full cross-machine trace simulation remain unproved."}


def render_state_fact_schemas(report, bridge_name='raw_surface_signature_bridge'):
    if bridge_name not in ('raw_surface_signature_bridge', 'raw_surface_crypto_guard_bridge'):
        raise ValueError('unsupported state guard bridge identifier')
    if report.get("status") != "exported_unchecked":
        return []
    lines = ["open SylphTRFormal.TamarinSurfaceStateBridge", ""]
    for i, schema in enumerate(report["schemas"]):
        route = schema["route_index"]
        link = "fun slot => " if schema['verified_links'] else "fun _ => "
        for row in schema["verified_links"]:
            link += (f"if slot = {row['slot']} then some ({row['message_index']}, "
                     f"⟨{row['key'][0]}, {row['key'][1]}⟩) else ")
        link += "none"
        lines.extend([
            f"def raw_state_schema_{i} : StateFactSchema := {{",
            f"  symbol := {schema['symbol']}", f"  ownerTerm := .atom {schema['owner_atom']}",
            f"  header := source_state_header_{route}", f"  layout := source_state_layout_{route}",
            f"  verifiedLink := {link}", "}",
            f"def raw_state_fact_{i} : Option GroundFact := do",
            f"  let before ← runProjectedTrace {bridge_name} raw_surface_shared_trace_rules",
            f"    (raw_surface_shared_trace_ops.take {schema['prefix_length']}) raw_surface_shared_trace_initial",
            f"  let execution ← executeProjectedRule {bridge_name} before.pool",
            f"    raw_surface_execution_rule_{schema['rule_index']}",
            f"  execution.produced[{schema['conclusion_index']}]?",
            f"def raw_state_frame_{i} : Option (Frame Target) :=",
            f"  raw_state_fact_{i}.bind (projectStateFact {bridge_name} raw_state_schema_{i})",
            f"theorem raw_state_projection_nonempty_{i} : raw_state_frame_{i}.isSome = true := by decide",
            f"#print axioms raw_state_projection_nonempty_{i}",
            f"def raw_state_source_{i} : Option (Frame Message) :=",
            f"  raw_state_frame_{i}.bind checkedDecodeFrame",
            f"theorem raw_state_source_nonempty_{i} : raw_state_source_{i}.isSome = true := by decide",
            f"#print axioms raw_state_source_nonempty_{i}",
            f"theorem raw_state_source_roundtrip_{i} (frame : Frame Target) (source : Frame Message)",
            f"    (projected : raw_state_frame_{i} = some frame)",
            f"    (decoded : raw_state_source_{i} = some source) : encodeFrame source = frame := by",
            f"  apply checked_frame_roundtrip frame source",
            f"  simpa [raw_state_source_{i}, projected] using decoded",
            f"#print axioms raw_state_source_roundtrip_{i}",
            f"theorem raw_state_projection_header_{i} (fact : GroundFact) (frame : Frame Target)",
            f"    (accepted : projectStateFact {bridge_name} raw_state_schema_{i} fact = some frame) :",
            f"    frame.header = source_state_header_{route} ∧ frame.layout = source_state_layout_{route} := by",
            f"  have sound := project_state_header_sound {bridge_name} raw_state_schema_{i} fact frame accepted",
            "  exact ⟨sound.2.2.2.1, sound.2.2.2.2⟩", "",
        ])
    return lines


def build_state_consumers(state_bridge, routes, rules, segments, blocks, states, event_slots, owners):
    """Finite single-state continuation scope; retain every excluded load segment.

    No key authority, network inputs or replacement source programs are invented.
    This admission is not a proof of the Python extractor or unbounded traces.
    """
    consumers, unsupported = [], []
    for segment_index, segment in enumerate(segments):
        loads = [item['route_index'] for item in segment['source_items']
                 if item['kind'] == 'state' and routes[item['route_index']]['target_operation'] == 'load']
        if not loads:
            continue

        def reject(reason):
            unsupported.append({'step_id': segment['step_id'], 'reason': reason})

        items = segment['source_items']
        if (len(loads) != 1 or items[0] != {'kind': 'state', 'route_index': loads[0]}
                or any(item['kind'] != 'block' for item in items[1:])):
            reject('requires a single initial state load followed by local blocks; network/fresh/state combinations remain unproved')
            continue
        route = routes[loads[0]]
        schemas = [(i, schema) for i, schema in enumerate(state_bridge['schemas'])
                   if schema['header'] == route['source_header'] and schema['layout'] == route['source_layout']]
        matches = [(i, rule) for i, rule in enumerate(rules) if rule['name'] == 'Step_' + segment['step_id']]
        if len(schemas) != 1 or len(matches) != 1:
            reject('requires unique actual producer checkpoint and consumer rule')
            continue
        schema_index, schema = schemas[0]
        rule_index, rule = matches[0]
        if (len(rule['premises']) != 1 or rule['premises'][0]['symbol_slot'] != schema['symbol']
                or rule['conclusions'] or rule['bindings']):
            reject('consumer needs additional premises, bindings or conclusions')
            continue
        instructions = [op for item in items[1:] for op in blocks[item['block_index']]['source_instructions']]
        if any(op['kind'] not in ('requireVerified', 'requireEqual', 'emit') for op in instructions):
            reject('consumer contains key-sensitive or unsupported local instructions')
            continue
        events, unknown_action = [], False
        for action_index, action in enumerate(rule['actions']):
            event_id = action['name'].removeprefix('Event_')
            if event_id in event_slots and action['name'] == 'Event_' + event_id:
                if not action['arguments'] or action['persistent']:
                    unknown_action = True
                    break
                events.append({'action_index': action_index, 'arity': len(action['arguments']),
                               'label': event_slots[event_id]})
            elif action['name'] not in ('Eq', 'Event_HostStepReached_' + segment['step_id']):
                unknown_action = True
                break
        if unknown_action or [op['label'] for op in instructions if op['kind'] == 'emit'] != [e['label'] for e in events]:
            reject('unmapped or mismatching observable action')
            continue
        if not events:
            reject('consumer has no declared event observation')
            continue
        consumers.append({'step_id': segment['step_id'], 'segment_index': segment_index,
                          'schema_index': schema_index, 'rule_index': rule_index,
                          'state_id': schema['header']['state_id'], 'actor': owners[segment['role']],
                          'allowed_actors': sorted(owners[role] for role in states[route['state_id']]['access_roles']),
                          'persistent': schema['header']['persistent'], 'events': events})
    return {'status': 'exported_unchecked' if consumers else 'unsupported' if unsupported else 'not_applicable',
            'consumers': consumers, 'unsupported_segments': unsupported, 'full_refinement_proved': False,
            'boundary': 'Concrete single-state local continuation and declared-event observation only; '
                        'network/key-context/multi-state continuations and full MSR refinement remain unproved.'}


def render_state_consumers(report, bridge_name):
    if bridge_name not in ('raw_surface_signature_bridge', 'raw_surface_crypto_guard_bridge'):
        raise ValueError('unsupported state guard bridge identifier')
    lines = []
    for i, row in enumerate(report['consumers']):
        schema, segment, actor = row['schema_index'], row['segment_index'], row['actor']
        prefix = f'state_consumer_{i}'
        lines.extend([
            f'def {prefix}_frame : Frame Target := raw_state_frame_{schema}.getD ⟨⟨0, 0, false⟩, [], []⟩',
            f'def {prefix}_source_frame : Frame Message := raw_state_source_{schema}.getD ⟨⟨0, 0, false⟩, [], []⟩',
            f'example : raw_state_frame_{schema} = some {prefix}_frame := by decide',
            f'example : raw_state_source_{schema} = some {prefix}_source_frame := by decide',
            f'def {prefix}_policy : AccessPolicy := fun state => if state = {row["state_id"]} then {row["allowed_actors"]} else []',
            f'def {prefix}_contexts : Nat → KeyContext := fun _ => ⟨[], []⟩',
            f'def {prefix}_empty : State Message := ⟨fun _ => none, [], fun _ => false⟩',
            f'def {prefix}_target := runTargetMachine {prefix}_policy {prefix}_contexts',
            f'  (target_machine_{segment} (fun _ => 0) (fun _ => none))',
            f'  ⟨encodeState {prefix}_empty, [{prefix}_frame], {actor}⟩',
            f'def {prefix}_source := runSourceMachine {prefix}_policy {prefix}_contexts',
            f'  (source_machine_{segment} (fun _ => 0) (fun _ => none))',
            f'  ⟨{prefix}_empty, [{prefix}_source_frame], {actor}⟩',
            f'theorem state_consumer_correspondence_{i} : {prefix}_target = {prefix}_source.map encodeMachine := by',
            f'  unfold {prefix}_target {prefix}_source',
            f'  rw [machine_translation_{segment}]',
            f'  exact resume_checked_pool_compilation {prefix}_policy {prefix}_contexts',
            f'    (source_machine_{segment} (fun _ => 0) (fun _ => none)) {prefix}_empty {actor}',
            f'    [{prefix}_frame] [{prefix}_source_frame] (by decide)',
            f'#print axioms state_consumer_correspondence_{i}',
            f'def {prefix}_raw := raw_state_fact_{schema}.bind (fun fact =>',
            f'  executeProjectedRule {bridge_name} [fact] raw_surface_execution_rule_{row["rule_index"]})',
            f'def {prefix}_raw_events : Option (List (Nat × Target)) := do',
            f'  let execution ← {prefix}_raw',
        ])
        observed = []
        for event_index, event in enumerate(row['events']):
            action = f'event{event_index}'
            lines.append(f'  let {action} ← execution.actions[{event["action_index"]}]?')
            terms = []
            for field in range(event['arity']):
                name = f'arg{event_index}_{field}'
                lines.extend([f'  let {name}Raw ← {action}.arguments[{field}]?',
                              f'  let {name} ← checkedProjectGround {bridge_name} (normalizeTerm {bridge_name}.policy {name}Raw)'])
                terms.append(name)
            packed = terms[-1]
            for term in reversed(terms[:-1]):
                packed = f'(.binary .pair {term} {packed})'
            observed.append(f'({event["label"]}, {packed})')
        lines.extend([
            '  pure [' + ', '.join(observed) + ']',
            f'theorem state_consumer_nonempty_{i} : {prefix}_target.isSome = true ∧ {prefix}_raw.isSome = true := by decide',
            f'#print axioms state_consumer_nonempty_{i}',
            f'theorem state_consumer_events_{i} : {prefix}_target.map (fun final => final.runtime.events) = {prefix}_raw_events := by decide',
            f'#print axioms state_consumer_events_{i}',
            f'theorem state_consumer_pool_{i} :',
            f'    {prefix}_target.map (fun final => final.pool.length) = some {int(row["persistent"])} ∧',
            f'    {prefix}_raw.map (fun final => final.nextPool.length) = some {int(row["persistent"])} := by decide',
            f'#print axioms state_consumer_pool_{i}', '',
        ])
    return lines
