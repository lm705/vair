package io.github.lm705.vair.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import io.github.lm705.vair.R
import io.github.lm705.vair.data.Reasons
import io.github.lm705.vair.data.ServerForm
import io.github.lm705.vair.ui.Editing
import io.github.lm705.vair.ui.Model
import io.github.lm705.vair.ui.parts.ActionRow
import io.github.lm705.vair.ui.parts.Button
import io.github.lm705.vair.ui.parts.Field
import io.github.lm705.vair.ui.parts.Icon
import io.github.lm705.vair.ui.parts.LocalSides
import io.github.lm705.vair.ui.parts.QuietButton
import io.github.lm705.vair.ui.parts.Sheet
import io.github.lm705.vair.ui.parts.Words
import io.github.lm705.vair.ui.theme.Gold
import io.github.lm705.vair.ui.theme.OnGold
import io.github.lm705.vair.ui.theme.Type
import io.github.lm705.vair.ui.theme.colors

private val groupNames = mapOf(
    "basic" to R.string.form_basic, "transport" to R.string.form_transport, "security" to R.string.form_security,
    "protocol" to R.string.form_protocol, "speed" to R.string.form_speed, "obfs" to R.string.form_obfs,
)

/** What the fields are called in the user's language. */
private val fieldNames = mapOf(
    "name" to R.string.name, "address" to R.string.field_address, "port" to R.string.field_port, "password" to R.string.field_password,
    "private_key" to R.string.field_private_key, "peer_public_key" to R.string.field_peer_key, "pre_shared_key" to R.string.field_shared_key,
    "addresses" to R.string.field_interface, "user_name" to R.string.field_user, "method" to R.string.field_method,
    "ss_plugin" to R.string.field_plugin, "network" to R.string.field_network, "header_type" to R.string.field_header,
    "path" to R.string.field_path, "host_header" to R.string.field_host, "service_name" to R.string.field_service,
    "grpc_mode" to R.string.field_grpc_mode, "xhttp_mode" to R.string.field_xhttp_mode, "xhttp_extra" to R.string.field_xhttp_extra,
    "header_type_kcp" to R.string.field_kcp_header, "kcp_domain" to R.string.field_kcp_domain, "seed" to R.string.field_kcp_seed,
    "security" to R.string.field_security, "fingerprint" to R.string.field_fingerprint, "allow_insecure" to R.string.field_insecure,
    "pinned_cert" to R.string.field_pin, "pin_sha256" to R.string.field_pin, "verify_cert_name" to R.string.field_cert_name,
    "public_key" to R.string.field_public_key, "vless_encryption" to R.string.field_vless_encryption, "encryption" to R.string.field_encryption,
    "up_mbps" to R.string.field_up, "down_mbps" to R.string.field_down, "port_hopping" to R.string.field_ports,
    "obfs_type" to R.string.field_obfs, "obfs_password" to R.string.field_obfs_password,
    "congestion_control" to R.string.field_congestion, "udp_relay_mode" to R.string.field_relay,
)

/** What a switch does when it is on. */
private val switches = mapOf("allow_insecure" to R.string.field_insecure_about)

/** Those that are called the same in every language. */
private val names = mapOf(
    "uuid" to "UUID", "mtu" to "MTU", "reserved" to "Reserved", "authority" to "Authority", "final_mask" to "Finalmask", "sni" to "SNI", "alpn" to "ALPN",
    "ech" to "ECH", "short_id" to "Short ID", "spider_x" to "SpiderX", "mldsa65_verify" to "ML-DSA-65", "flow" to "Flow", "alter_id" to "AlterID", "json" to "JSON",
)

@Composable
private fun nameOf(field: ServerForm.Field) = fieldNames[field.name]?.let { stringResource(it) } ?: names[field.name] ?: field.name

/** The fields of a server, as the library says them; which there are depends on what is in them. */
@Composable
fun ColumnScope.Edit(model: Model) {
    val c = colors
    val editing = model.editing ?: return
    val form = editing.form
    val sides = LocalSides.current
    Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = sides).padding(bottom = 16.dp)) {
        if (editing.subscription.isNotEmpty()) {
            Words(stringResource(R.string.edit_copy, editing.subscription), Type.small, c.dim, Modifier.padding(16.dp, 14.dp, 16.dp, 0.dp))
        }
        for (group in form.groups) {
            Group(groupNames.getValue(group.name))
            for (field in group.fields) {
                key(field.name) {
                    when (field.kind) {
                        ServerForm.CHOICE -> ActionRow(nameOf(field), shown(field, form), end = { Icon(Icon.DOWN, c.dim, size = 20.dp) }) { editing.choosing = field }
                        ServerForm.SWITCH -> Switch(nameOf(field), switches[field.name]?.let { stringResource(it) }.orEmpty(), form.on(field.key)) {
                            editing.put(field.key, it)
                        }
                        else -> Typed(field, editing)
                    }
                }
            }
        }
    }
    val wrong = form.problem.ifEmpty { form.useless }
    Column(Modifier.navigationBarsPadding().padding(horizontal = sides).padding(16.dp, 10.dp), Arrangement.spacedBy(8.dp)) {
        if (wrong.isNotEmpty()) Words(Reasons.text(LocalContext.current, wrong), Type.small, c.red, lines = 3)
        val ready = editing.changed && form.problem.isEmpty()
        Button(stringResource(R.string.save), if (ready) Gold else c.panel, if (ready) OnGold else c.dim, Modifier.fillMaxWidth(), ready) { model.saveServer() }
    }
}

/** What is chosen; nothing is what the engine takes by itself. */
@Composable
private fun shown(field: ServerForm.Field, form: ServerForm) = called(form.text(field.key).ifEmpty { field.options.first() })

@Composable
private fun called(option: String) = option.ifEmpty { stringResource(R.string.by_default) }

@Composable
private fun Typed(field: ServerForm.Field, editing: Editing) {
    var typed by remember(editing) { mutableStateOf(TextFieldValue(editing.form.text(field.key))) }
    val number = field.kind == ServerForm.NUMBER
    val several = field.kind == ServerForm.LINES
    Column(Modifier.padding(16.dp, 5.dp), Arrangement.spacedBy(4.dp)) {
        val name = nameOf(field)
        if (field.kind != ServerForm.LINES) Words(name, Type.small, colors.dim)
        Field(
            typed,
            {
                if (number && !it.text.all(Char::isDigit)) return@Field
                if (it.text != typed.text) editing.put(field.key, if (number) it.text.toIntOrNull() ?: 0 else it.text)
                typed = it
            },
            field.example, lines = if (several) 8 else 1, says = name, quiet = true,
            // Keys and passwords are among them: a keyboard is asked not to learn them.
            keys = KeyboardOptions(
                autoCorrectEnabled = false,
                keyboardType = if (number) KeyboardType.Number else if (field.name == "name") KeyboardType.Text else KeyboardType.Uri,
                imeAction = if (several) ImeAction.Default else ImeAction.Next,
            ),
        )
    }
}

/** What is asked over the form: one of the options, or whether to leave it as it was. */
@Composable
fun EditSheets(model: Model) {
    val c = colors
    val editing = model.editing ?: return
    Sheet(editing.choosing, { editing.choosing = null }, stringResource(R.string.close), { c.raised }, { c.dim }) { field ->
        Words(nameOf(field), Type.title, c.text, Modifier.padding(16.dp, 2.dp, 16.dp, 8.dp))
        val now = editing.form.text(field.key).ifEmpty { field.options.first() }
        for (option in field.options) {
            Option(called(option), "", option == now) {
                editing.put(field.key, option)
                editing.choosing = null
            }
        }
    }
    Sheet(Unit.takeIf { editing.leaving }, { editing.leaving = false }, stringResource(R.string.close), { c.raised }, { c.dim }) {
        Words(stringResource(R.string.edit_leave), Type.body, c.text, Modifier.padding(20.dp, 4.dp))
        Row(Modifier.padding(16.dp, 14.dp), Arrangement.spacedBy(10.dp)) {
            QuietButton(stringResource(R.string.cancel), c.text, Modifier.weight(1f)) { editing.leaving = false }
            Button(stringResource(R.string.edit_drop), c.red, c.back, Modifier.weight(1f)) { model.back() }
        }
    }
}
