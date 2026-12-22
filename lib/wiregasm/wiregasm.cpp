// SPDX-License-Identifier: GPL-2.0-or-later
#include "wiregasm.h"
#include "lib.h"
#include <epan/packet.h>
#include <epan/prefs-int.h>
#include <epan/prefs.h>
#include <epan/proto.h>
#include <epan/register.h>
#include <epan/wslua/init_wslua.h>
#include <wireshark/ws_version.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>

using namespace std;
// XXX: g_io_channel_unix_new isn't exported in glib after
// the emscrpten patch, but is referenced in gtester.c
//
// We could use -s ERROR_ON_UNDEFINED_SYMBOLS=0 to avoid defining it here
// GIOChannel* g_io_channel_unix_new (gint fd) {
//   return NULL;
// }

static const char *UPLOAD_DIR = "/uploads";
static const char *DEFAULT_PLUGINS_DIR = "/plugins";
static gboolean wg_initialized = FALSE;
static e_prefs *prefs_p;

static guint wg_apply_decode_as_pref_cb(pref_t *pref, gpointer user_data) {
  if (prefs_get_type(pref) == PREF_DECODE_AS_RANGE) {
    module_t *module = (module_t *)user_data;
    const char *table_name = prefs_get_name(pref);
    range_t *range = prefs_get_range_value_real(pref, pref_current);

    if (table_name != NULL && range != NULL) {
      dissector_table_t sub_dissectors = find_dissector_table(table_name);
      if (sub_dissectors != NULL) {
        dissector_handle_t handle =
            dissector_table_get_dissector_handle(sub_dissectors, module->title);
        if (handle != NULL) {
          dissector_add_uint_range(table_name, range, handle);
        }
      }
    }
  }

  return 0;
}

static guint wg_apply_decode_as_module_cb(module_t *module, gpointer user_data _U_) {
  prefs_pref_foreach(module, wg_apply_decode_as_pref_cb, module);
  return 0;
}

static void wg_apply_decode_as_defaults() {
  prefs_modules_foreach(prefs_get_module_tree(), wg_apply_decode_as_module_cb, NULL);
}

void failure_message(const char *msg_format, va_list ap) {
  va_list ap_copy;
  va_copy(ap_copy, ap);

  int needed_size = vsnprintf(NULL, 0, msg_format, ap) + 1; // Get required size
  char *formatted_msg = (char *)malloc(needed_size);

  if (formatted_msg) {
    vsnprintf(formatted_msg, needed_size, msg_format, ap_copy);
    on_status(ERROR, formatted_msg);
    free(formatted_msg);
  }

  va_end(ap_copy);
}

void open_failure_message(const char *filename _U_, int err _U_, bool for_writing _U_) {
}

void read_failure_message(const char *filename _U_, int err _U_) {
}

void write_failure_message(const char *filename _U_, int err _U_) {
}

void rename_failure_message(const char *old_filename _U_, const char *new_filename _U_, int err _U_) {
}

void cfile_open_failure_message(const char *filename _U_, int err _U_, char *err_info _U_) {
}

void cfile_dump_open_failure_message(const char *filename _U_, int err _U_, char *err_info _U_,
                                     int file_type_subtype _U_) {
}

void cfile_read_failure_message(const char *filename _U_, int err _U_, char *err_info _U_) {
}

void cfile_write_failure_message(const char *in_filename _U_, const char *out_filename _U_,
                                 int err _U_, char *err_info _U_,
                                 uint64_t framenum _U_, int file_type_subtype _U_) {
}

void cfile_close_failure_message(const char *filename _U_, int err _U_, char *err_info _U_) {
}

static const struct report_message_routines wg_report_routines = {
    failure_message,
    failure_message,
    open_failure_message,
    read_failure_message,
    write_failure_message,
    rename_failure_message,
    cfile_open_failure_message,
    cfile_dump_open_failure_message,
    cfile_read_failure_message,
    cfile_write_failure_message,
    cfile_close_failure_message};

string wg_ws_version() {
  char version[32];
  snprintf(version, sizeof(version), "%d.%d.%d", WIRESHARK_VERSION_MAJOR, WIRESHARK_VERSION_MINOR, WIRESHARK_VERSION_MICRO);
  return string(version);
}

string wg_get_upload_dir() {
  return string(UPLOAD_DIR);
}

string wg_get_plugins_dir() {
  if (!wg_initialized) {
    return string(DEFAULT_PLUGINS_DIR);
  }

  // get_plugins_dir relies on configuration_init being called
  // which only happens in wg_init
  return string(get_plugins_dir(WG_ENV_PREFIX));
}

vector<string> wg_get_columns() {
  vector<string> v;

  column_info *cinfo = NULL;
  build_column_format_array(cinfo, prefs_p->num_cols, TRUE);

  for (unsigned i = 0; i < cinfo->num_cols; i++) {
    if (!get_column_visible(i))
      continue;

    v.push_back(string(cinfo->columns[i].col_title));
  }

  col_cleanup(cinfo);

  return v;
}

string wg_upload_file(string name, int buffer_ptr, size_t size) {
  char *path = g_build_filename(UPLOAD_DIR, name.c_str(), nullptr);

  gchar *buffer = (gchar *)buffer_ptr;

  g_file_set_contents(path, buffer, size, NULL);

  string ret(path);
  g_free(path);
  g_free(buffer);
  return ret;
}

bool wg_reload_lua_plugins() {
  if (!wg_initialized) {
    return false;
  }

  wslua_reload_plugins(NULL, NULL, WG_ENV_PREFIX);

  on_status(INFO, "Reload complete!");

  return true;
}

bool wg_init() {
  if (wg_initialized) {
    on_status(WARN, "Already initialized!");
    return true;
  }

  on_status(INFO, "Initializing..");

  init_report_message("wiregasm", &wg_report_routines);

  // cleanup any previous state
  free_progdirs();

  init_process_policies();
  relinquish_special_privs_perm();

  // A program in a "bin" directory counts as installed, so plugins come from
  // PLUGIN_DIR (/plugins) rather than a build-tree "plugins/wireshark".
  char *cerr_msg = configuration_init("/bin/wiregasm", "wireshark");
  if (cerr_msg != NULL) {
    on_status(ERROR, cerr_msg);
    g_free(cerr_msg);
    return false;
  }

  const char *plugin_dir = get_plugins_dir(WG_ENV_PREFIX);

  if (plugin_dir == NULL || strlen(plugin_dir) == 0) {
    on_status(ERROR, "Failed to get plugins dir");
    return false;
  }

  ws_log_set_level(LOG_LEVEL_INFO);

  timestamp_set_type(TS_RELATIVE);
  timestamp_set_precision(TS_PREC_AUTO);
  timestamp_set_seconds_type(TS_SECONDS_DEFAULT);
  wtap_init(TRUE, WG_ENV_PREFIX, NULL, 0);

  on_status(INFO, "Registering all dissectors");

  // register all dissectors
  // the columns Wireshark 4.x defaulted to (5.0's Wireshark flavor adds Delta)
  static const char *col_fmt[] = {"No.", "%m", "Time", "%t",
                                  "Source", "%s", "Destination", "%d",
                                  "Protocol", "%p", "Length", "%L",
                                  "Info", "%i"};
  epan_app_data_t app_data = {};
  app_data.env_var_prefix = WG_ENV_PREFIX;
  app_data.col_fmt = col_fmt;
  app_data.num_cols = G_N_ELEMENTS(col_fmt) / 2;
  app_data.register_func = register_all_protocols;
  app_data.handoff_func = register_all_protocol_handoffs;
  if (!epan_init(NULL, NULL, TRUE, &app_data)) {
    on_status(INFO, "Failure registering dissectors");
    return false;
  }

  on_status(INFO, "Loading preferences");

  prefs_p = epan_load_settings();

  prefs_apply_all();
  wg_apply_decode_as_defaults();

  on_status(INFO, "Initializing color filters");

  gchar *err_msg;
  if (!color_filters_init(&err_msg, NULL, WG_ENV_PREFIX)) {
    on_status(WARN, err_msg);
    g_free(err_msg);
  }

  wg_initialized = true;

  on_status(INFO, "Initialization complete");

  return wg_initialized;
}

void wg_destroy() {
  reset_tap_listeners();
  epan_cleanup();
  wtap_cleanup();
  free_progdirs();

  wg_initialized = FALSE;
}

void wg_prefs_apply_all() {
  prefs_apply_all();
  wg_apply_decode_as_defaults();
}

// Wireshark 4.6 numbers preference types 0, 1, 2, ...; earlier versions used
// bit flags, which is what wiregasm has always exposed (PrefType in
// src/types.ts). Keep exposing the bit flags.
static int wg_pref_type_flag(int type) {
  switch (type) {
  case PREF_UINT:
    return 1 << 0;
  case PREF_BOOL:
    return 1 << 1;
  case PREF_ENUM:
    return 1 << 2;
  case PREF_STRING:
    return 1 << 3;
  case PREF_RANGE:
    return 1 << 4;
  case PREF_STATIC_TEXT:
    return 1 << 5;
  case PREF_UAT:
    return 1 << 6;
  case PREF_SAVE_FILENAME:
    return 1 << 7;
  case PREF_COLOR:
    return 1 << 8;
  case PREF_CUSTOM:
    return 1 << 9;
  case PREF_DIRNAME:
    return 1 << 11;
  case PREF_DECODE_AS_RANGE:
    return 1 << 13;
  case PREF_OPEN_FILENAME:
    return 1 << 14;
  case PREF_PASSWORD:
    return 1 << 15;
  case PREF_PROTO_TCP_SNDAMB_ENUM:
    return 1 << 16;
  case PREF_DISSECTOR:
    return 1 << 17;
  default:
    return 0;
  }
}

void wg_set_pref_values(pref_t *pref, PrefData *res) {
  res->name = prefs_get_name(pref);
  res->title = prefs_get_title(pref);
  res->description = prefs_get_description(pref);

  int type = prefs_get_type(pref);
  res->type = wg_pref_type_flag(type);

  switch (type) {
  case PREF_UINT:
    res->uint_value = prefs_get_uint_value(pref, pref_current);
    if (prefs_get_uint_base(pref) != 10)
      res->uint_base_value = prefs_get_uint_base(pref);
    break;

  case PREF_BOOL:
    res->bool_value = prefs_get_bool_value(pref, pref_current);
    break;

  case PREF_STRING:
  case PREF_SAVE_FILENAME:
  case PREF_OPEN_FILENAME:
  case PREF_DIRNAME:
  case PREF_PASSWORD:
    res->string_value = string(prefs_get_string_value(pref, pref_current));
    break;

  case PREF_RANGE:
  case PREF_DECODE_AS_RANGE: {
    char *range_str = range_convert_range(NULL, prefs_get_range_value_real(pref, pref_current));
    res->range_value = string(range_str);
    wmem_free(NULL, range_str);
    break;
  }
  case PREF_ENUM: {
    const enum_val_t *enums;

    for (enums = prefs_get_enumvals(pref); enums->name; enums++) {
      PrefEnum e;
      e.name = string(enums->name);
      e.description = string(enums->description);
      e.value = enums->value;
      e.selected = false;

      if (enums->value == prefs_get_enum_value(pref, pref_current)) {
        e.selected = true;
      }

      res->enum_value.push_back(e);
    }
    break;
  }

  case PREF_UAT:
  case PREF_COLOR:
  case PREF_CUSTOM:
  case PREF_STATIC_TEXT:
    /* TODO */
    break;
  }
}

PrefResponse wg_get_pref(string module_name, string pref_name) {
  PrefResponse res;
  res.code = -1;

  pref_t *pref = prefs_find_preference(prefs_find_module(module_name.c_str()), pref_name.c_str());
  if (pref == NULL) {
    return res;
  }

  res.code = 0;

  wg_set_pref_values(pref, &res.data);

  return res;
}

struct PrefModuleHolder {
  vector<PrefModule> modules;
  bool root;
};

guint wg_list_modules_cb(module_t *module, gpointer user_data) {
  PrefModuleHolder *holder = (PrefModuleHolder *)user_data;

  if (holder->root && module->parent != NULL) {
    return 0;
  }

  PrefModuleHolder subholder;
  subholder.root = false;

  PrefModule m;

  m.use_gui = module->use_gui;

  if (module->name) {
    m.name = string(module->name);
  }

  if (module->title) {
    m.title = string(module->title);
  }

  if (module->description) {
    m.description = string(module->description);
  }

  if (prefs_module_has_submodules(module)) {
    prefs_modules_foreach_submodules(module->submodules, wg_list_modules_cb, &subholder);
    m.submodules = subholder.modules;
  }

  holder->modules.push_back(m);

  return 0;
}

vector<PrefModule> wg_list_modules() {
  PrefModuleHolder holder;
  holder.root = true;
  prefs_modules_foreach(prefs_get_module_tree(), wg_list_modules_cb, &holder);
  return holder.modules;
}

guint wg_list_preferences_cb(pref_t *pref, gpointer user_data) {
  vector<PrefData> *prefs = (vector<PrefData> *)user_data;

  PrefData p;
  wg_set_pref_values(pref, &p);
  prefs->push_back(p);

  return 0;
}

vector<PrefData> wg_list_preferences(string module_name) {
  vector<PrefData> prefs;
  module_t *mod = prefs_find_module(module_name.c_str());

  if (mod != NULL) {
    prefs_pref_foreach(mod, wg_list_preferences_cb, &prefs);
  }

  return prefs;
}

SetPrefResponse wg_set_pref(string module_name, string pref_name, string value) {
  SetPrefResponse res;

  module_t *mod = prefs_find_module(module_name.c_str());
  pref_t *p = prefs_find_preference(mod, pref_name.c_str());

  if (p == NULL) {
    res.code = -1;
    res.error = "Preference not found";
    return res;
  }

  int type = prefs_get_type(p);

  // handle decode as range ourselves
  if (type == PREF_DECODE_AS_RANGE) {
    // merge with default range so builtin ports are preserved, while
    // avoiding unbounded growth from repeatedly appending current values.
    range_t *default_range = prefs_get_range_value_real(p, pref_default);
    char *default_range_str = range_convert_range(NULL, default_range);

    string merged_str;
    if (default_range_str != NULL && strlen(default_range_str) > 0) {
      merged_str = string(default_range_str) + "," + value;
    } else {
      merged_str = value;
    }
    wmem_free(NULL, default_range_str);

    range_t *merged_range = NULL;
    convert_ret_t ret = range_convert_str(NULL, &merged_range, merged_str.c_str(), prefs_get_max_value(p));

    if (ret != CVT_NO_ERROR) {
      res.code = -1;
      res.error = "Invalid range";
      return res;
    }

    if (prefs_set_range_value(p, merged_range, pref_stashed)) {
      pref_unstash_data_t unstashed_data;

      unstashed_data.module = mod;
      unstashed_data.handle_decode_as = true;

      pref_unstash(p, &unstashed_data);
      prefs_apply(mod);
    }

    res.code = 0;
    return res;
  }

  // use prefs_set_pref for all other types for now

  char pref[4096];
  prefs_set_pref_e ret;
  char *errmsg = NULL;

  snprintf(pref, sizeof(pref), "%s.%s:%s", module_name.c_str(), pref_name.c_str(), value.c_str());

  ret = prefs_set_pref(pref, &errmsg);

  res.code = ret;

  if (errmsg) {
    res.error = string(errmsg);
    g_free(errmsg);
  }

  return res;
}

CheckFilterResponse wg_check_filter(string filter) {
  CheckFilterResponse res;

  df_error_t *err_info = NULL;
  dfilter_t *dfp;

  if (dfilter_compile(filter.c_str(), &dfp, &err_info)) {
    dfilter_free(dfp);
    res.ok = true;
  } else {
    res.ok = false;
  }

  if (err_info) {
    res.error = string(err_info->msg);
    g_free(err_info);
  }

  return res;
}

DissectSession::DissectSession(string _path) : path(_path) {
  cap_file_init(&this->capture_file);
  build_column_format_array(&this->capture_file.cinfo, prefs_p->num_cols, TRUE);
  this->filter_table = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, wg_session_filter_free);
}

LoadResponse DissectSession::load() {
  char *err_ret = NULL;

  LoadResponse r;

  summary_tally s;

  int ret = wg_session_process_load(&this->capture_file, this->path.c_str(), &s, &err_ret);

  r.code = ret;

  if (err_ret) {
    r.error = string(err_ret);
    g_free(err_ret);
  }

  // populate summary
  r.summary.filename = string(s.filename);
  r.summary.file_type = string(wtap_file_type_subtype_description(s.file_type));
  r.summary.file_encap_type = string(wtap_encap_description(s.file_encap_type));
  r.summary.file_length = s.file_length;
  r.summary.packet_count = s.packet_count;
  r.summary.start_time = s.start_time;
  r.summary.stop_time = s.stop_time;
  r.summary.elapsed_time = s.elapsed_time;

  return r;
}

/* summary_fill_in() reads provider.wth, which a live session does not have. */
static void wg_live_summary(capture_file *cf, Summary &s) {
  s.filename = "live";
  s.file_type = string(wtap_file_type_subtype_description(cf->cd_t));
  s.file_encap_type = string(wtap_encap_description(cf->lnk_t));
  s.file_length = (unsigned int)cf->f_datalen;
  s.packet_count = cf->count;
  s.start_time = 0;
  s.stop_time = 0;
  s.elapsed_time = nstime_to_sec(&cf->elapsed_time);

  if (cf->count > 0) {
    frame_data *first = wg_get_frame(cf, 1);
    frame_data *last = wg_get_frame(cf, cf->count);

    if (first)
      s.start_time = nstime_to_sec(&first->abs_ts);
    if (last)
      s.stop_time = nstime_to_sec(&last->abs_ts);
  }
}

LoadResponse DissectSession::openLive() {
  LoadResponse r;

  wg_live_open(&this->capture_file);
  g_hash_table_remove_all(this->filter_table);

  r.code = 0;
  wg_live_summary(&this->capture_file, r.summary);

  return r;
}

LoadResponse DissectSession::appendFrames(int buffer_ptr, size_t size) {
  char *err_ret = NULL;
  guint32 added = 0;

  LoadResponse r;

  /* Caller allocated with Module._malloc; we free so JS need not export _free. */
  r.code = wg_live_append(&this->capture_file, (const guint8 *)buffer_ptr, size,
                          &added, &err_ret);
  free((void *)(uintptr_t)buffer_ptr);

  if (err_ret) {
    r.error = string(err_ret);
    g_free(err_ret);
  }

  /* Cached filter results are bitmaps sized for the old frame count. */
  if (added > 0)
    g_hash_table_remove_all(this->filter_table);

  wg_live_summary(&this->capture_file, r.summary);

  return r;
}

Follow DissectSession::follow(string follow, string filter) {
  char *err_ret = NULL;
  Follow ret = wg_process_follow(&this->capture_file, follow.c_str(), filter.c_str(), &err_ret);

  // XXX: propagate?
  if (err_ret) {
    g_free(err_ret);
  }

  return ret;
}

FramesResponse DissectSession::getFrames(string filter, int skip, int limit) {
  char *err_ret = NULL;
  FramesResponse ret = wg_process_frames(&this->capture_file, this->filter_table, filter.c_str(), skip, limit, &err_ret);

  // XXX: propagate?
  if (err_ret) {
    g_free(err_ret);
  }

  return ret;
}

Frame DissectSession::getFrame(int number) {
  char *err_ret = NULL;
  Frame f = wg_process_frame(&this->capture_file, number, &err_ret);

  // XXX: propagate?
  if (err_ret) {
    g_free(err_ret);
  }

  return f;
}

TapResponse DissectSession::tap(MapInput taps) {
  return wg_session_process_tap(&this->capture_file, taps);
}

DownloadResponse DissectSession::download(string token) {
  return wg_session_process_download(&this->capture_file, token.c_str());
}

DissectSession::~DissectSession() {
  wg_live_close(&this->capture_file);

  if (this->capture_file.provider.frames != NULL) {
    free_frame_data_sequence(this->capture_file.provider.frames);
    this->capture_file.provider.frames = NULL;
  }

  g_hash_table_destroy(this->filter_table);
  epan_free(this->capture_file.epan);
  col_cleanup(&this->capture_file.cinfo);
  cf_close(&this->capture_file);
}

FilterCompletionResponse wg_complete_filter(string field) {
  FilterCompletionResponse res;
  res.fields = wg_session_process_complete(field.c_str());
  return res;
}

// {"graph0":"packets","filter0":"frame.number<=100"}
IoGraphResult DissectSession::iograph(MapInput args) {
  if (args["interval"].empty()) {
    args["interval"] = "1000";
  }
  return wg_session_process_iograph(&this->capture_file, args);
}

// ============================================================================
// Protocol enable/disable functions
// ============================================================================

vector<ProtocolInfo> wg_list_protocols() {
  vector<ProtocolInfo> result;
  void *cookie = NULL;
  int proto_id;

  for (proto_id = proto_get_first_protocol(&cookie); proto_id != -1;
       proto_id = proto_get_next_protocol(&cookie)) {
    protocol_t *protocol = find_protocol_by_id(proto_id);
    if (protocol == NULL)
      continue;

    ProtocolInfo info;
    info.id = proto_id;

    const char *filter_name = proto_get_protocol_filter_name(proto_id);
    if (filter_name) {
      info.name = string(filter_name);
    }

    const char *long_name = proto_get_protocol_long_name(protocol);
    if (long_name) {
      info.long_name = string(long_name);
    }

    info.enabled = proto_is_protocol_enabled(protocol);
    info.enabled_by_default = proto_is_protocol_enabled_by_default(protocol);
    info.can_toggle = proto_can_toggle_protocol(proto_id);

    result.push_back(info);
  }

  return result;
}

bool wg_set_protocol_enabled(int proto_id, bool enabled) {
  protocol_t *protocol = find_protocol_by_id(proto_id);
  if (protocol == NULL) {
    return false;
  }

  if (!proto_can_toggle_protocol(proto_id)) {
    return false;
  }

  proto_set_decoding(proto_id, enabled);
  return true;
}

bool wg_set_protocol_enabled_by_name(string proto_name, bool enabled) {
  int proto_id = proto_get_id_by_filter_name(proto_name.c_str());
  if (proto_id == -1) {
    return false;
  }

  return wg_set_protocol_enabled(proto_id, enabled);
}

// ============================================================================
// Heuristic dissector enable/disable functions
// ============================================================================

// Callback data for collecting heuristic dissectors
struct HeurCollectorData {
  vector<HeuristicInfo> *results;
};

// Callback for each heuristic entry within a table
static void heur_entry_collector_cb(const char *table_name _U_, struct heur_dtbl_entry *entry, void *user_data) {
  HeurCollectorData *data = (HeurCollectorData *)user_data;

  HeuristicInfo info;

  if (entry->short_name) {
    info.short_name = string(entry->short_name);
  }

  if (entry->display_name) {
    info.display_name = string(entry->display_name);
  }

  if (entry->list_name) {
    info.list_name = string(entry->list_name);
  }

  if (entry->protocol) {
    const char *proto_name = proto_get_protocol_short_name(entry->protocol);
    if (proto_name) {
      info.protocol_name = string(proto_name);
    }
    // Get the protocol ID so we can link heuristics to their parent protocol
    info.protocol_id = proto_get_id(entry->protocol);
  } else {
    info.protocol_id = -1;
  }

  info.enabled = entry->enabled;
  info.enabled_by_default = entry->enabled_by_default;

  data->results->push_back(info);
}

// Callback for each heuristic table
static void heur_table_collector_cb(const char *table_name, struct heur_dissector_list *table _U_, void *user_data) {
  // Iterate all entries in this table
  heur_dissector_table_foreach(table_name, heur_entry_collector_cb, user_data);
}

vector<HeuristicInfo> wg_list_heuristic_dissectors() {
  vector<HeuristicInfo> result;
  HeurCollectorData data;
  data.results = &result;

  // Iterate all heuristic tables, then entries within each
  dissector_all_heur_tables_foreach_table(heur_table_collector_cb, &data, NULL);

  return result;
}

bool wg_set_heuristic_enabled(string short_name, bool enabled) {
  heur_dtbl_entry_t *entry = find_heur_dissector_by_unique_short_name(short_name.c_str());
  if (entry == NULL) {
    return false;
  }

  entry->enabled = enabled;
  return true;
}
