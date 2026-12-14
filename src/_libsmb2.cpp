// Python binding for libsmb2: synchronous client API.
// The Windows socket headers must come before the Python headers.
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <poll.h>
#endif
#include <fcntl.h>

#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <deque>
#include <cstring>
#include <map>
#include <mutex>
#include <deque>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

extern "C" {
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <smb2/smb2-errors.h>
}

namespace py = pybind11;

// poll(2) on POSIX, WSAPoll on Windows. libsmb2 uses the platform's own POLLIN/POLLOUT values.
#ifdef _WIN32
using PollFd = WSAPOLLFD;
static inline int poll_socket(PollFd* pfd, int timeout_ms) { return WSAPoll(pfd, 1, timeout_ms); }
#else
using PollFd = struct pollfd;
static inline int poll_socket(PollFd* pfd, int timeout_ms) { return ::poll(pfd, 1, timeout_ms); }
#endif

// Raise OSError(errno, message). Python maps the errno to FileNotFoundError,
// PermissionError, and so on. The instance is built here and raised with its own type: with PyErr_SetObject(
// PyExc_OSError, tuple) and another exception being handled (an except or finally block), CPython (before 3.12)
// creates the instance for exception chaining but leaves OSError as the type, and pybind11 then fails with
// "MISMATCH of original and normalized active exception types".
[[noreturn]] static void raise_oserror(int err, const std::string& message)
{
    py::object exc = py::reinterpret_borrow<py::object>(PyExc_OSError)(err, message);
    PyErr_SetObject(reinterpret_cast<PyObject*>(Py_TYPE(exc.ptr())), exc.ptr());
    throw py::error_already_set();
}

class Session
{
public:
    Session()
    {
        m_smb2 = smb2_init_context();
        if (!m_smb2)
        {
            raise_oserror(ENOMEM, "smb2_init_context failed");
        }
        install_break_hooks(m_smb2);
    }

    // The break callback has no user pointer, so it finds this Session through the context's opaque pointer.
    // Every libsmb2 context this Session ever owns needs both, including the fresh ones renew_context() makes.
    void install_break_hooks(smb2_context* ctx)
    {
        smb2_set_opaque(ctx, this);
        smb2_set_oplock_or_lease_break_callback(ctx, &Session::break_callback);
    }

    ~Session()
    {
        if (m_smb2)
        {
            if (m_connected)
            {
                smb2_disconnect_share(m_smb2);
            }
            // Pending requests are flushed with an error callback here, so
            // m_pending must still be alive: it is destroyed after this body.
            smb2_destroy_context(m_smb2);
            m_smb2 = nullptr;
        }
    }

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    void connect(const std::string& server, const std::string& share, const std::string& user,
                 const std::string& password, const std::string& domain, int signing, int encryption, int timeout)
    {
        require_context();
        // signing: 0 = off, 1 = enabled (used if the server asks), 2 = required (fail rather than go unsigned)
        if (signing < 0 || signing > 2 || encryption < 0 || encryption > 2)
        {
            throw std::invalid_argument("signing and encryption must be 0, 1 or 2");
        }
        if (m_connected)
        {
            throw std::runtime_error("already connected; call disconnect() first");
        }
        // libsmb2 has no call to put the encryption setting back to its default, and a failed attempt can leave
        // the context half-connected. So every attempt after the first starts from a fresh context.
        if (m_attempted)
        {
            renew_context();
        }
        smb2_set_user(m_smb2, user.c_str());
        smb2_set_password(m_smb2, password.c_str());
        if (!domain.empty())
        {
            smb2_set_domain(m_smb2, domain.c_str());
        }
        smb2_set_security_mode(m_smb2, signing == 2 ? (SMB2_NEGOTIATE_SIGNING_ENABLED | SMB2_NEGOTIATE_SIGNING_REQUIRED)
                                                    : (signing == 1 ? SMB2_NEGOTIATE_SIGNING_ENABLED : 0));
        smb2_set_sign(m_smb2, signing == 2 ? 1 : 0);
        // encryption: 0 = auto (libsmb2's default: use it if the server/share demands it),
        //             1 = off (never), 2 = required (SMB 3 encryption or fail)
        if (encryption == 1)
        {
            smb2_set_seal(m_smb2, 0);
        }
        else if (encryption == 2)
        {
            smb2_set_seal(m_smb2, 1);
        }
        if (timeout > 0)
        {
            smb2_set_timeout(m_smb2, timeout);
            m_timeout = timeout;
        }
        m_attempted = true;
        int rc;
        {
            py::gil_scoped_release nogil;   // blocking network call
            rc = smb2_connect_share(m_smb2, server.c_str(), share.c_str(), user.c_str());
        }
        check(rc);
        m_connected = true;
    }

    // Replace the libsmb2 context with a new one, carrying over the settings that must survive a reconnect:
    // the client GUID (needed to reclaim durable handles) and the timeout. Anything else is set again by connect().
    void renew_context()
    {
        if (m_servicing)
        {
            throw std::runtime_error("session is being serviced by another thread; use one thread per Session");
        }
        smb2_context* fresh = smb2_init_context();
        if (!fresh)
        {
            raise_oserror(ENOMEM, "smb2_init_context failed");
        }
        uint8_t guid[SMB2_GUID_SIZE];
        std::memcpy(guid, smb2_get_client_guid(m_smb2), SMB2_GUID_SIZE);
        smb2_set_client_guid(fresh, guid);
        if (m_timeout > 0)
        {
            smb2_set_timeout(fresh, m_timeout);
        }
        install_break_hooks(fresh);
        // Requests still pending on the old context are completed with an error by the destroy call
        // (m_pending is still alive).
        smb2_destroy_context(m_smb2);
        m_smb2 = fresh;
    }

    void disconnect()
    {
        if (m_connected)
        {
            m_connected = false;
            py::gil_scoped_release nogil;
            smb2_disconnect_share(m_smb2);
        }
    }

    bool connected() const { return m_connected; }

    // The client GUID identifies this client to the server. Durable handles can only be reclaimed by a
    // later connection that presents the same GUID, so set it (before connect) when you plan to reconnect.
    py::bytes client_guid() const
    {
        require_context();
        return py::bytes(smb2_get_client_guid(m_smb2), SMB2_GUID_SIZE);
    }

    void set_client_guid(const py::bytes& guid)
    {
        require_context();
        if (m_connected)
        {
            throw std::runtime_error("set the client GUID before connect()");
        }
        std::string g = guid;
        if (g.size() != SMB2_GUID_SIZE)
        {
            throw py::value_error("client GUID must be 16 bytes");
        }
        smb2_set_client_guid(m_smb2, reinterpret_cast<const uint8_t*>(g.data()));
    }

    // Close the TCP connection without logoff or tree disconnect, like a network failure. Open durable
    // handles stay on the server so that a new Session can reclaim them. The Session is unusable afterwards.
    void abort()
    {
        if (!m_smb2)
        {
            return;
        }
        if (m_servicing)
        {
            throw std::runtime_error("session is being serviced by another thread; use one thread per Session");
        }
        m_connected = false;
        // Outstanding requests are completed with an error by the destroy call (m_pending is still alive).
        smb2_destroy_context(m_smb2);
        m_smb2 = nullptr;
    }

    py::bytes read_file(const std::string& path)
    {
        require_connected();
        smb2fh* fh = open(path, O_RDONLY);
        std::string out;
        const uint32_t chunk = smb2_get_max_read_size(m_smb2) ? smb2_get_max_read_size(m_smb2) : 65536;
        std::vector<uint8_t> buf(chunk);
        uint64_t offset = 0;
        int rc = 0;
        while (true)
        {
            {
                py::gil_scoped_release nogil;
                rc = smb2_pread(m_smb2, fh, buf.data(), chunk, offset);
            }
            if (rc <= 0)
            {
                break;
            }
            out.append(reinterpret_cast<const char*>(buf.data()), static_cast<size_t>(rc));
            offset += static_cast<uint64_t>(rc);
        }
        close_quietly(fh);
        check(rc);   // rc == 0 is end of file
        return py::bytes(out);
    }

    void write_file(const std::string& path, const py::bytes& data, bool truncate)
    {
        require_connected();
        std::string payload = data;   // copy, so the GIL can be released
        smb2fh* fh = open(path, O_WRONLY | O_CREAT | (truncate ? O_TRUNC : 0));
        const uint32_t chunk = smb2_get_max_write_size(m_smb2) ? smb2_get_max_write_size(m_smb2) : 65536;
        uint64_t offset = 0;
        int rc = 0;
        while (offset < payload.size())
        {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(chunk, payload.size() - offset));
            {
                py::gil_scoped_release nogil;
                rc = smb2_pwrite(m_smb2, fh, reinterpret_cast<const uint8_t*>(payload.data()) + offset, n, offset);
            }
            if (rc < 0)
            {
                break;
            }
            offset += static_cast<uint64_t>(rc);
        }
        close_quietly(fh);
        check(rc);
    }

    py::dict stat(const std::string& path)
    {
        require_connected();
        smb2_stat_64 st{};
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = smb2_stat(m_smb2, path.c_str(), &st);
        }
        check(rc);
        return stat_to_dict(st);
    }

    std::vector<std::string> listdir(const std::string& path)
    {
        require_connected();
        smb2dir* dir = smb2_opendir(m_smb2, path.c_str());
        if (!dir)
        {
            raise_oserror(EIO, smb2_get_error(m_smb2));
        }
        std::vector<std::string> names;
        while (smb2dirent* ent = smb2_readdir(m_smb2, dir))
        {
            const std::string name = ent->name;
            if (name != "." && name != "..")
            {
                names.push_back(name);
            }
        }
        smb2_closedir(m_smb2, dir);
        return names;
    }

    void mkdir(const std::string& path)  { simple(&smb2_mkdir, path); }
    void rmdir(const std::string& path)  { simple(&smb2_rmdir, path); }
    void unlink(const std::string& path) { simple(&smb2_unlink, path); }

    void rename(const std::string& from, const std::string& to)
    {
        require_connected();
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = smb2_rename(m_smb2, from.c_str(), to.c_str());
        }
        check(rc);
    }

    // ------------------------------------------------------------------
    // Raw asynchronous layer.
    //
    // submit_*() queue one SMB2 request and return an id. Nothing is sent
    // until the session is serviced by poll() or wait(), which release the
    // GIL while they block. Replies are copied into a Pending record by a
    // callback that runs inside smb2_service() and never touches Python.
    // take(id) returns the record as a dict once is_done(id) is true.
    // ------------------------------------------------------------------

    uint64_t submit_create(const std::string& path, uint32_t desired_access, uint32_t file_attributes,
                           uint32_t share_access, uint32_t disposition, uint32_t options, uint8_t oplock,
                           uint32_t impersonation, const py::bytes& contexts)
    {
        require_idle_connected();
        auto p = make_pending(KIND_CREATE);
        p->path = path;
        p->keep = std::string(contexts);
        smb2_create_request req{};
        req.requested_oplock_level = oplock;
        req.impersonation_level = impersonation;
        req.desired_access = desired_access;
        req.file_attributes = file_attributes;
        req.share_access = share_access;
        req.create_disposition = disposition;
        req.create_options = options;
        req.name = p->path.c_str();
        req.create_context = p->keep.empty() ? nullptr : reinterpret_cast<uint8_t*>(&p->keep[0]);
        req.create_context_length = static_cast<uint32_t>(p->keep.size());
        smb2_pdu* pdu = smb2_cmd_create_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_close(const py::bytes& file_id, uint16_t flags)
    {
        require_idle_connected();
        auto p = make_pending(KIND_CLOSE);
        smb2_close_request req{};
        req.flags = flags;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_close_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_notify(const py::bytes& file_id, uint16_t flags, uint32_t filter, uint32_t output_len)
    {
        require_idle_connected();
        auto p = make_pending(KIND_NOTIFY);
        smb2_change_notify_request req{};
        req.flags = flags;
        req.output_buffer_length = output_len;
        req.completion_filter = filter;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_change_notify_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_ioctl(const py::bytes& file_id, uint32_t ctl_code, const py::bytes& input,
                          uint32_t max_output, uint32_t flags)
    {
        require_idle_connected();
        auto p = make_pending(KIND_IOCTL);
        p->keep = std::string(input);   // libsmb2 does NOT copy ioctl input: it must outlive the send
        smb2_ioctl_request req{};
        req.ctl_code = ctl_code;
        req.max_output_response = max_output;
        req.flags = flags;
        req.input_count = static_cast<uint32_t>(p->keep.size());
        req.input = p->keep.empty() ? nullptr : &p->keep[0];
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_ioctl_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_lock(const py::bytes& file_id, const std::vector<std::tuple<uint64_t, uint64_t, uint32_t>>& locks,
                         uint8_t sequence_number, uint32_t sequence_index)
    {
        require_idle_connected();
        if (locks.empty() || locks.size() > 0xffff)
        {
            throw py::value_error("lock needs between 1 and 65535 elements");
        }
        if (sequence_number > 15)
        {
            throw py::value_error("lock sequence number is 4 bits (0..15)");
        }
        auto p = make_pending(KIND_LOCK);
        for (const auto& l : locks)
        {
            smb2_lock_element e{};
            e.offset = std::get<0>(l);
            e.length = std::get<1>(l);
            e.flags = std::get<2>(l);
            p->locks.push_back(e);
        }
        smb2_lock_request req{};
        req.lock_count = static_cast<uint16_t>(p->locks.size());
        req.lock_sequence_number = sequence_number;
        req.lock_sequence_index = sequence_index;
        req.locks = p->locks.data();
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_lock_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // ---- QUERY_INFO / SET_INFO / QUERY_DIRECTORY ------------------------------
    // libsmb2 decodes QUERY_INFO replies and encodes SET_INFO requests as typed
    // structs, and only for the classes below. Anything else would make libsmb2 fail
    // the whole connection when the reply arrives, so it is refused up front.

    static bool query_info_supported(uint8_t type, uint8_t cls)
    {
        if (type == SMB2_0_INFO_FILE)
        {
            return cls == SMB2_FILE_BASIC_INFORMATION || cls == SMB2_FILE_STANDARD_INFORMATION ||
                   cls == SMB2_FILE_POSITION_INFORMATION || cls == SMB2_FILE_ALL_INFORMATION ||
                   cls == SMB2_FILE_NETWORK_OPEN_INFORMATION;
        }
        if (type == SMB2_0_INFO_FILESYSTEM)
        {
            return cls == SMB2_FILE_FS_VOLUME_INFORMATION || cls == SMB2_FILE_FS_SIZE_INFORMATION ||
                   cls == SMB2_FILE_FS_DEVICE_INFORMATION || cls == SMB2_FILE_FS_ATTRIBUTE_INFORMATION ||
                   cls == SMB2_FILE_FS_FULL_SIZE_INFORMATION;
        }
        return false;
    }

    uint64_t submit_query_info(const py::bytes& file_id, uint8_t info_type, uint8_t info_class, uint32_t output_len)
    {
        require_idle_connected();
        if (!query_info_supported(info_type, info_class))
        {
            throw py::value_error("unsupported info_type/info_class for query_info");
        }
        auto p = make_pending(KIND_QUERY_INFO);
        p->info_type = info_type;
        p->info_class = info_class;
        smb2_query_info_request req{};
        req.info_type = info_type;
        req.file_info_class = info_class;
        req.output_buffer_length = output_len;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_query_info_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // Times are Windows FILETIME values. 0 leaves a time unchanged and 0xFFFFFFFFFFFFFFFF
    // stops later operations on this handle from updating it. file_attributes 0 = unchanged.
    uint64_t submit_set_basic(const py::bytes& file_id, uint64_t creation, uint64_t access, uint64_t write,
                              uint64_t change, uint32_t file_attributes)
    {
        require_idle_connected();
        auto p = make_pending(KIND_SET_INFO);
        smb2_file_basic_info bi{};
        bi.creation_time = filetime_to_tv(creation);
        bi.last_access_time = filetime_to_tv(access);
        bi.last_write_time = filetime_to_tv(write);
        bi.change_time = filetime_to_tv(change);
        bi.file_attributes = file_attributes;
        smb2_set_info_request req{};
        req.info_type = SMB2_0_INFO_FILE;
        req.file_info_class = SMB2_FILE_BASIC_INFORMATION;
        req.input_data = &bi;      // encoded (copied) inside smb2_cmd_set_info_async
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_set_info_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_set_eof(const py::bytes& file_id, uint64_t end_of_file)
    {
        require_idle_connected();
        auto p = make_pending(KIND_SET_INFO);
        smb2_file_end_of_file_info ei{};
        ei.end_of_file = end_of_file;
        smb2_set_info_request req{};
        req.info_type = SMB2_0_INFO_FILE;
        req.file_info_class = SMB2_FILE_END_OF_FILE_INFORMATION;
        req.input_data = &ei;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_set_info_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_set_disposition(const py::bytes& file_id, bool delete_on_close)
    {
        require_idle_connected();
        auto p = make_pending(KIND_SET_INFO);
        smb2_file_disposition_info di{};
        di.delete_pending = delete_on_close ? 1 : 0;
        smb2_set_info_request req{};
        req.info_type = SMB2_0_INFO_FILE;
        req.file_info_class = SMB2_FILE_DISPOSITION_INFORMATION;
        req.input_data = &di;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_set_info_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // Rename (link = false) or hard-link (link = true) an open handle. new_name is relative to
    // the share root, with backslashes. The handle needs DELETE access to be renamed.
    uint64_t submit_set_name(const py::bytes& file_id, const std::string& new_name, bool replace_if_exists, bool link)
    {
        require_idle_connected();
        auto p = make_pending(KIND_SET_INFO);
        p->path = new_name;
        smb2_file_rename_info ni{};     // smb2_file_link_info has the same layout
        ni.replace_if_exist = replace_if_exists ? 1 : 0;
        ni.file_name = reinterpret_cast<const uint8_t*>(p->path.c_str());
        smb2_set_info_request req{};
        req.info_type = SMB2_0_INFO_FILE;
        req.file_info_class = link ? SMB2_FILE_LINK_INFORMATION : SMB2_FILE_RENAME_INFORMATION;
        req.input_data = &ni;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_set_info_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // ---- Security descriptors: QUERY_INFO / SET_INFO with SMB2_0_INFO_SECURITY --------------
    // libsmb2 decodes a queried descriptor into struct smb2_security_descriptor (owner, group and DACL;
    // the struct has no SACL) and encodes SET_INFO from that struct. Its byte-level codec is private and
    // not exported from a shared libsmb2, so the descriptor crosses to Python as tuples of the fields:
    //   descriptor = (control, owner_sid | None, group_sid | None, dacl | None)
    //   sid        = (revision, authority: 6 bytes, [sub_authority, ...])
    //   dacl       = (revision, [ace, ...])
    //   ace        = (type, flags, mask, sid | None, object_flags, object_type, inherited_object_type,
    //                 application_data, raw)
    // additional_information is the SecurityInformation mask (OWNER/GROUP/DACL_SECURITY_INFORMATION).

    uint64_t submit_query_security(const py::bytes& file_id, uint32_t additional_information, uint32_t output_len)
    {
        require_idle_connected();
        auto p = make_pending(KIND_QUERY_SECURITY);
        smb2_query_info_request req{};
        req.info_type = SMB2_0_INFO_SECURITY;
        req.file_info_class = 0;
        req.additional_information = additional_information;
        req.output_buffer_length = output_len;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_query_info_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_set_security(const py::bytes& file_id, uint32_t additional_information, const py::tuple& descriptor)
    {
        require_idle_connected();
        // smb2_cmd_set_info_async() encodes the descriptor into the PDU before it returns, so the struct
        // and everything it points to only has to outlive that call: local storage is enough.
        SdStorage storage;
        smb2_security_descriptor sd = build_sd(descriptor, storage);
        auto p = make_pending(KIND_SET_INFO);
        smb2_set_info_request req{};
        req.info_type = SMB2_0_INFO_SECURITY;
        req.file_info_class = 0;
        req.additional_information = additional_information;
        req.input_data = &sd;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_set_info_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_query_dir(const py::bytes& file_id, uint8_t info_class, uint8_t flags, const std::string& pattern,
                              uint32_t output_len, uint32_t file_index)
    {
        require_idle_connected();
        auto p = make_pending(KIND_QUERY_DIR);
        p->path = pattern;
        smb2_query_directory_request req{};
        req.file_information_class = info_class;
        req.flags = flags;
        req.file_index = file_index;
        req.output_buffer_length = output_len;
        req.name = p->path.c_str();
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_query_directory_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // ---- READ / WRITE / FLUSH on an open handle --------------------------------
    // One request moves at most max_read_size()/max_write_size() bytes, and a server without
    // multi-credit support answers with at most 64 KiB, so replies can be shorter than asked.
    // The Python layer loops over short reads and writes.

    uint64_t submit_read(const py::bytes& file_id, uint64_t offset, uint32_t length)
    {
        require_idle_connected();
        if (length == 0 || length > smb2_get_max_read_size(m_smb2))
        {
            throw py::value_error("read length must be between 1 and max_read_size()");
        }
        auto p = make_pending(KIND_READ);
        p->keep.assign(length, '\0');      // libsmb2 reads straight into this buffer
        smb2_read_request req{};
        req.length = length;
        req.offset = offset;
        req.buf = reinterpret_cast<uint8_t*>(&p->keep[0]);
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_read_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_write(const py::bytes& file_id, uint64_t offset, const py::bytes& data, uint32_t flags)
    {
        require_idle_connected();
        auto p = make_pending(KIND_WRITE);
        p->keep = std::string(data);       // libsmb2 does not copy it: keep it alive until sent
        if (p->keep.empty() || p->keep.size() > smb2_get_max_write_size(m_smb2))
        {
            throw py::value_error("write size must be between 1 and max_write_size()");
        }
        smb2_write_request req{};
        req.length = static_cast<uint32_t>(p->keep.size());
        req.offset = offset;
        req.buf = reinterpret_cast<const uint8_t*>(p->keep.data());
        req.flags = flags;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_write_async(m_smb2, &req, 0, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_flush(const py::bytes& file_id)
    {
        require_idle_connected();
        auto p = make_pending(KIND_FLUSH);
        smb2_flush_request req{};
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_flush_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // ---- oplock / lease breaks ------------------------------------------------------------------------------
    // The server can take back caching rights at any time by sending a break notification. libsmb2 hands it to
    // break_callback() while the session is being serviced; the notification is queued here for Python and the
    // acknowledgement follows break_policy: 0 = release everything, 1 = keep what the server still allows,
    // 2 = leases only: do not acknowledge, the application calls submit_lease_break_ack() itself.
    py::list take_breaks()
    {
        std::deque<BreakEvent> events;
        {
            std::lock_guard<std::mutex> g(m_break_mutex);
            events.swap(m_breaks);
        }
        py::list out;
        for (const auto& e : events)
        {
            py::dict d;
            if (e.lease)
            {
                d["type"] = "lease";
                d["lease_key"] = py::bytes(e.key);
                d["epoch"] = e.epoch;
                d["flags"] = e.flags;
                d["current_state"] = e.current_state;
                d["new_state"] = e.new_state;
                d["reason"] = e.reason;
                d["access_mask_hint"] = e.access_hint;
                d["share_mask_hint"] = e.share_hint;
            }
            else
            {
                d["type"] = "oplock";
                d["file_id"] = py::bytes(e.key);
                d["level"] = e.oplock_level;
            }
            out.append(d);
        }
        return out;
    }

    int break_policy() const { return m_break_policy.load(); }

    void set_break_policy(int policy)
    {
        if (policy < 0 || policy > 2)
        {
            throw py::value_error("break policy must be 0 (release), 1 (accept) or 2 (manual)");
        }
        m_break_policy = policy;
    }

    // Acknowledge a lease break yourself (break policy "manual"). `state` must be within what the notification
    // allowed (its new_state); LEASE_NONE gives everything up.
    uint64_t submit_lease_break_ack(const py::bytes& lease_key, uint32_t state)
    {
        require_idle_connected();
        const std::string k = lease_key;
        if (k.size() != SMB2_LEASE_KEY_SIZE)
        {
            throw py::value_error("lease key must be exactly 16 bytes");
        }
        auto p = make_pending(KIND_LEASE_BREAK);
        smb2_lease_break_acknowledgement req{};
        std::memcpy(req.lease_key, k.data(), SMB2_LEASE_KEY_SIZE);
        req.lease_state = state;
        smb2_pdu* pdu = smb2_cmd_lease_break_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint32_t max_read_size() const { require_context(); return smb2_get_max_read_size(m_smb2); }
    uint32_t max_write_size() const { require_context(); return smb2_get_max_write_size(m_smb2); }
    uint16_t dialect() const { require_context(); return smb2_get_dialect(m_smb2); }

    // poll(2) event mask libsmb2 currently wants (POLLIN, plus POLLOUT while data is queued).
    int events() const
    {
        require_connected();
        return static_cast<int>(smb2_which_events(m_smb2));
    }

    uint64_t submit_echo()
    {
        require_idle_connected();
        auto p = make_pending(KIND_ECHO);
        smb2_pdu* pdu = smb2_cmd_echo_async(m_smb2, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // Ask the server to cancel an outstanding request. The original request still
    // completes, usually with STATUS_CANCELLED. CANCEL has no server reply: libsmb2
    // completes it locally once sent, and its record is released automatically.
    void submit_cancel(uint64_t id)
    {
        require_idle_connected();
        auto it = m_pending.find(id);
        if (it == m_pending.end())
        {
            throw py::key_error("unknown request id");
        }
        if (it->second->done)
        {
            throw py::value_error("request already completed");
        }
        auto p = make_pending(KIND_CANCEL);
        smb2_pdu* pdu = smb2_cmd_cancel_async(m_smb2, it->second->msg_id, &Session::on_done, p.get());
        enqueue(std::move(p), pdu);
    }

    bool is_done(uint64_t id) const
    {
        auto it = m_pending.find(id);
        if (it == m_pending.end())
        {
            throw py::key_error("unknown request id");
        }
        return it->second->done;
    }

    size_t pending_count() const { return m_pending.size(); }

    // Wait up to timeout_ms (-1 = forever) for socket activity, then process it.
    // Returns the ids of requests that completed. GIL is released while blocking.
    std::vector<uint64_t> poll(int timeout_ms)
    {
        require_connected();
        std::vector<uint64_t> before = done_ids();
        service_once(timeout_ms);
        return newly_done(before);
    }

    // Service the session until request `id` completes or timeout_ms (-1 = forever)
    // expires. Returns true if it completed. Ctrl-C raises KeyboardInterrupt.
    bool wait(uint64_t id, int timeout_ms)
    {
        require_connected();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms < 0 ? 0 : timeout_ms);
        while (!is_done(id))
        {
            int slice = 100;   // short slices: lets Python signals run and picks up requests submitted meanwhile
            if (timeout_ms >= 0)
            {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
                if (left <= 0)
                {
                    return false;
                }
                slice = static_cast<int>(std::min<long long>(slice, left));
            }
            service_once(slice);
        }
        return true;
    }

    // Remove a finished request and return its result as a dict.
    py::dict take(uint64_t id)
    {
        auto it = m_pending.find(id);
        if (it == m_pending.end())
        {
            throw py::key_error("unknown request id");
        }
        if (!it->second->done)
        {
            throw py::value_error("request has not completed");
        }
        std::unique_ptr<Pending> p = std::move(it->second);
        m_pending.erase(it);

        py::dict d;
        static const char* names[] = {"create", "close", "notify", "ioctl", "lock", "echo", "cancel",
                                      "query_info", "set_info", "query_directory", "read", "write", "flush",
                                      "query_security", "lease_break"};
        d["kind"] = names[p->kind];
        d["status"] = p->status;   // NT status, 0 = success
        d["errno"] = p->status ? nterror_to_errno(p->status) : 0;
        d["message"] = p->status ? std::string(nterror_to_str(p->status)) : std::string();
        switch (p->kind)
        {
        case KIND_CREATE:
            d["file_id"] = py::bytes(p->file_id);
            d["oplock_level"] = p->oplock;
            d["flags"] = p->rflags;
            d["create_action"] = p->create_action;
            d["creation_time"] = p->times[0];
            d["last_access_time"] = p->times[1];
            d["last_write_time"] = p->times[2];
            d["change_time"] = p->times[3];
            d["allocation_size"] = p->alloc;
            d["end_of_file"] = p->eof;
            d["file_attributes"] = p->file_attributes;
            d["contexts"] = py::bytes(p->blob);
            break;
        case KIND_IOCTL:
            d["ctl_code"] = p->ctl_code;
            d["output"] = py::bytes(p->blob);
            break;
        case KIND_NOTIFY:
        {
            py::list changes;
            for (const auto& c : p->changes)
            {
                changes.append(py::make_tuple(c.first, py::str(c.second)));
            }
            d["changes"] = changes;
            break;
        }
        case KIND_QUERY_INFO:
        {
            py::dict info;
            for (const auto& f : p->fields)
            {
                info[py::str(f.first)] = f.second;
            }
            for (const auto& f : p->text_fields)
            {
                info[py::str(f.first)] = py::str(f.second);
            }
            d["info"] = info;
            break;
        }
        case KIND_QUERY_DIR:
            d["buffer"] = py::bytes(p->blob);
            break;
        case KIND_QUERY_SECURITY:
            d["descriptor"] = p->sd ? sd_to_py(*p->sd) : py::object(py::none());
            break;
        case KIND_READ:
            d["data"] = py::bytes(p->keep.data(), p->count);
            break;
        case KIND_WRITE:
            d["count"] = p->count;
            break;
        default:
            break;
        }
        return d;
    }

    void set_timeout(int seconds)
    {
        require_context();
        smb2_set_timeout(m_smb2, seconds);
        m_timeout = seconds;
    }

    int fileno() const
    {
        require_connected();
        return static_cast<int>(smb2_get_fd(m_smb2));
    }

private:
    smb2_context* m_smb2 = nullptr;
    bool m_connected = false;
    bool m_attempted = false;   // connect() has already been tried on the current context
    int m_timeout = 0;          // last timeout set, carried to a renewed context

    enum Kind { KIND_CREATE, KIND_CLOSE, KIND_NOTIFY, KIND_IOCTL, KIND_LOCK, KIND_ECHO, KIND_CANCEL,
                KIND_QUERY_INFO, KIND_SET_INFO, KIND_QUERY_DIR, KIND_READ, KIND_WRITE, KIND_FLUSH,
                KIND_QUERY_SECURITY, KIND_LEASE_BREAK };

    // A queried security descriptor, copied out of libsmb2's reply inside on_done (no Python there).
    struct SidRec
    {
        uint8_t revision = 1;
        std::string authority;
        std::vector<uint32_t> sub_auth;
    };
    struct AceRec
    {
        uint8_t type = 0, flags = 0;
        uint32_t mask = 0, object_flags = 0;
        bool has_sid = false;
        SidRec sid;
        std::string object_type, inherited_object_type, application_data, raw;
    };
    struct SdRec
    {
        uint16_t control = 0;
        bool has_owner = false, has_group = false, has_dacl = false;
        SidRec owner, group;
        uint8_t dacl_revision = 0;
        std::vector<AceRec> aces;
    };

    // Backing storage for a struct smb2_security_descriptor built from Python for SET_INFO.
    struct SdStorage
    {
        std::deque<std::vector<uint32_t>> sids;   // smb2_sid ends in a flexible array; uint32_t keeps it aligned
        std::vector<smb2_ace> aces;
        std::deque<std::string> blobs;           // deque: pointers into earlier strings stay valid
        smb2_acl acl{};
    };

    static SidRec copy_sid(const smb2_sid* s)
    {
        SidRec r;
        r.revision = s->revision;
        r.authority.assign(reinterpret_cast<const char*>(s->id_auth), SID_ID_AUTH_LEN);
        r.sub_auth.assign(s->sub_auth, s->sub_auth + s->sub_auth_count);
        return r;
    }

    static std::unique_ptr<SdRec> copy_sd(const smb2_security_descriptor* sd)
    {
        auto r = std::make_unique<SdRec>();
        r->control = sd->control;
        if (sd->owner)
        {
            r->has_owner = true;
            r->owner = copy_sid(sd->owner);
        }
        if (sd->group)
        {
            r->has_group = true;
            r->group = copy_sid(sd->group);
        }
        if (sd->dacl)
        {
            r->has_dacl = true;
            r->dacl_revision = sd->dacl->revision;
            for (const smb2_ace* a = sd->dacl->aces; a; a = a->next)
            {
                AceRec ace;
                ace.type = a->ace_type;
                ace.flags = a->ace_flags;
                ace.mask = a->mask;
                ace.object_flags = a->flags;
                if (a->sid)
                {
                    ace.has_sid = true;
                    ace.sid = copy_sid(a->sid);
                }
                ace.object_type.assign(reinterpret_cast<const char*>(a->object_type), SMB2_OBJECT_TYPE_SIZE);
                ace.inherited_object_type.assign(reinterpret_cast<const char*>(a->inherited_object_type),
                                                 SMB2_OBJECT_TYPE_SIZE);
                if (a->ad_data && a->ad_len)
                {
                    ace.application_data.assign(a->ad_data, a->ad_len);
                }
                if (a->raw_data && a->raw_len)
                {
                    ace.raw.assign(a->raw_data, a->raw_len);
                }
                r->aces.push_back(std::move(ace));
            }
        }
        return r;
    }

    static py::object sid_to_py(const SidRec& s)
    {
        py::list subs;
        for (uint32_t v : s.sub_auth)
        {
            subs.append(v);
        }
        return py::make_tuple(s.revision, py::bytes(s.authority), subs);
    }

    static py::object sd_to_py(const SdRec& r)
    {
        py::object dacl = py::none();
        if (r.has_dacl)
        {
            py::list aces;
            for (const AceRec& a : r.aces)
            {
                aces.append(py::make_tuple(a.type, a.flags, a.mask, a.has_sid ? sid_to_py(a.sid) : py::object(py::none()),
                                           a.object_flags, py::bytes(a.object_type), py::bytes(a.inherited_object_type),
                                           py::bytes(a.application_data), py::bytes(a.raw)));
            }
            dacl = py::make_tuple(r.dacl_revision, aces);
        }
        return py::make_tuple(r.control, r.has_owner ? sid_to_py(r.owner) : py::object(py::none()),
                              r.has_group ? sid_to_py(r.group) : py::object(py::none()), dacl);
    }

    static smb2_sid* build_sid(const py::handle& h, SdStorage& st)
    {
        py::tuple t = h.cast<py::tuple>();
        if (t.size() != 3)
        {
            throw py::value_error("a SID is (revision, authority, sub_authorities)");
        }
        const std::string authority = t[1].cast<std::string>();
        const std::vector<uint32_t> subs = t[2].cast<std::vector<uint32_t>>();
        if (authority.size() != SID_ID_AUTH_LEN)
        {
            throw py::value_error("SID authority must be 6 bytes");
        }
        if (subs.size() > 15)
        {
            throw py::value_error("a SID has at most 15 sub-authorities");
        }
        const size_t size = offsetof(smb2_sid, sub_auth) + subs.size() * sizeof(uint32_t);
        st.sids.emplace_back((size + sizeof(uint32_t) - 1) / sizeof(uint32_t), 0u);
        auto* sid = reinterpret_cast<smb2_sid*>(st.sids.back().data());
        sid->revision = t[0].cast<uint8_t>();
        sid->sub_auth_count = static_cast<uint8_t>(subs.size());
        std::memcpy(sid->id_auth, authority.data(), SID_ID_AUTH_LEN);
        for (size_t i = 0; i < subs.size(); ++i)
        {
            sid->sub_auth[i] = subs[i];
        }
        return sid;
    }

    static void copy_guid(const py::handle& h, uint8_t* out)
    {
        const std::string g = h.cast<std::string>();
        if (!g.empty())
        {
            if (g.size() != SMB2_OBJECT_TYPE_SIZE)
            {
                throw py::value_error("ACE object types must be 16 bytes");
            }
            std::memcpy(out, g.data(), SMB2_OBJECT_TYPE_SIZE);
        }
    }

    static char* keep_blob(const py::handle& h, SdStorage& st, size_t& len)
    {
        st.blobs.push_back(h.cast<std::string>());
        len = st.blobs.back().size();
        return len ? &st.blobs.back()[0] : nullptr;
    }

    static smb2_security_descriptor build_sd(const py::tuple& t, SdStorage& st)
    {
        if (t.size() != 4)
        {
            throw py::value_error("a descriptor is (control, owner, group, dacl)");
        }
        smb2_security_descriptor sd{};
        sd.revision = 1;
        sd.control = t[0].cast<uint16_t>();
        if (!t[1].is_none())
        {
            sd.owner = build_sid(t[1], st);
        }
        if (!t[2].is_none())
        {
            sd.group = build_sid(t[2], st);
        }
        if (!t[3].is_none())
        {
            py::tuple dacl = t[3].cast<py::tuple>();
            if (dacl.size() != 2)
            {
                throw py::value_error("a DACL is (revision, aces)");
            }
            py::list aces = dacl[1].cast<py::list>();
            if (aces.size() > 0xffff)
            {
                throw py::value_error("an ACL holds at most 65535 ACEs");
            }
            st.aces.assign(aces.size(), smb2_ace{});    // sized once: the next pointers below stay valid
            for (size_t i = 0; i < aces.size(); ++i)
            {
                py::tuple a = aces[i].cast<py::tuple>();
                if (a.size() != 9)
                {
                    throw py::value_error("an ACE is (type, flags, mask, sid, object_flags, object_type, "
                                          "inherited_object_type, application_data, raw)");
                }
                smb2_ace& ace = st.aces[i];
                ace.ace_type = a[0].cast<uint8_t>();
                ace.ace_flags = a[1].cast<uint8_t>();
                ace.mask = a[2].cast<uint32_t>();
                if (!a[3].is_none())
                {
                    ace.sid = build_sid(a[3], st);
                }
                ace.flags = a[4].cast<uint32_t>();
                copy_guid(a[5], ace.object_type);
                copy_guid(a[6], ace.inherited_object_type);
                ace.ad_data = keep_blob(a[7], st, ace.ad_len);
                ace.raw_data = keep_blob(a[8], st, ace.raw_len);
                ace.next = i + 1 < aces.size() ? &st.aces[i + 1] : nullptr;
            }
            st.acl.revision = dacl[0].cast<uint8_t>();
            st.acl.ace_count = static_cast<uint16_t>(aces.size());
            st.acl.aces = aces.size() ? &st.aces[0] : nullptr;
            sd.dacl = &st.acl;
        }
        return sd;
    }

    struct Pending
    {
        Kind kind = KIND_ECHO;
        bool done = false;
        uint32_t status = 0;
        uint64_t msg_id = 0;
        std::string path;                       // kept alive until the request is sent
        std::string keep;                       // create contexts / ioctl input
        std::vector<smb2_lock_element> locks;
        // create
        std::string file_id;
        uint8_t oplock = 0, rflags = 0;
        uint32_t create_action = 0, file_attributes = 0;
        uint64_t times[4] = {0, 0, 0, 0}, alloc = 0, eof = 0;
        std::string blob;                       // create contexts out / ioctl output
        // ioctl
        uint32_t ctl_code = 0;
        // notify
        std::vector<std::pair<uint32_t, std::string>> changes;
        // query_info
        uint8_t info_type = 0, info_class = 0;
        std::vector<std::pair<std::string, uint64_t>> fields;
        std::vector<std::pair<std::string, std::string>> text_fields;
        // read / write
        uint32_t count = 0;
        // query_security
        std::unique_ptr<SdRec> sd;
    };

    std::map<uint64_t, std::unique_ptr<Pending>> m_pending;
    uint64_t m_next_id = 1;
    std::atomic<bool> m_servicing{false};
    bool m_broken = false;


    static smb2_timeval filetime_to_tv(uint64_t ft)
    {
        smb2_timeval tv;
        std::memset(&tv, 0, sizeof(tv));
        if (ft == 0)
        {
            return tv;                                  // libsmb2 encodes {0,0} as 0 = unchanged
        }
        if (ft == 0xFFFFFFFFFFFFFFFFULL)
        {
            tv.tv_sec = 0xffffffff;                     // libsmb2 encodes this as -1
            tv.tv_usec = 0xffffffff;
            return tv;
        }
        smb2_win_to_timeval(ft, &tv);
        return tv;
    }

    static uint64_t tv_to_filetime(const smb2_timeval& t)
    {
        smb2_timeval copy = t;
        return smb2_timeval_to_win(&copy);
    }

    static void add_basic(Pending* p, const smb2_file_basic_info& b)
    {
        p->fields.emplace_back("creation_time", b.creation_time_raw);
        p->fields.emplace_back("last_access_time", b.last_access_time_raw);
        p->fields.emplace_back("last_write_time", b.last_write_time_raw);
        p->fields.emplace_back("change_time", b.change_time_raw);
        p->fields.emplace_back("file_attributes", b.file_attributes);
    }

    static void add_standard(Pending* p, const smb2_file_standard_info& st)
    {
        p->fields.emplace_back("allocation_size", st.allocation_size);
        p->fields.emplace_back("end_of_file", st.end_of_file);
        p->fields.emplace_back("number_of_links", st.number_of_links);
        p->fields.emplace_back("delete_pending", st.delete_pending);
        p->fields.emplace_back("directory", st.directory);
    }

    static void fill_query_info(Pending* p, void* o)
    {
        const unsigned key = (static_cast<unsigned>(p->info_type) << 8) | p->info_class;
        switch (key)
        {
        case (SMB2_0_INFO_FILE << 8) | SMB2_FILE_BASIC_INFORMATION:
            add_basic(p, *static_cast<smb2_file_basic_info*>(o));
            break;
        case (SMB2_0_INFO_FILE << 8) | SMB2_FILE_STANDARD_INFORMATION:
            add_standard(p, *static_cast<smb2_file_standard_info*>(o));
            break;
        case (SMB2_0_INFO_FILE << 8) | SMB2_FILE_POSITION_INFORMATION:
            p->fields.emplace_back("current_byte_offset", static_cast<smb2_file_position_info*>(o)->current_byte_offset);
            break;
        case (SMB2_0_INFO_FILE << 8) | SMB2_FILE_ALL_INFORMATION:
        {
            auto* a = static_cast<smb2_file_all_info*>(o);
            add_basic(p, a->basic);
            add_standard(p, a->standard);
            p->fields.emplace_back("index_number", a->index_number);
            p->fields.emplace_back("ea_size", a->ea_size);
            p->fields.emplace_back("access_flags", a->access_flags);
            p->fields.emplace_back("current_byte_offset", a->current_byte_offset);
            p->fields.emplace_back("mode", a->mode);
            p->fields.emplace_back("alignment_requirement", a->alignment_requirement);
            p->text_fields.emplace_back("name", a->name ? reinterpret_cast<const char*>(a->name) : "");
            break;
        }
        case (SMB2_0_INFO_FILE << 8) | SMB2_FILE_NETWORK_OPEN_INFORMATION:
        {
            auto* n = static_cast<smb2_file_network_open_info*>(o);
            p->fields.emplace_back("creation_time", tv_to_filetime(n->creation_time));
            p->fields.emplace_back("last_access_time", tv_to_filetime(n->last_access_time));
            p->fields.emplace_back("last_write_time", tv_to_filetime(n->last_write_time));
            p->fields.emplace_back("change_time", tv_to_filetime(n->change_time));
            p->fields.emplace_back("allocation_size", n->allocation_size);
            p->fields.emplace_back("end_of_file", n->end_of_file);
            p->fields.emplace_back("file_attributes", n->file_attributes);
            break;
        }
        case (SMB2_0_INFO_FILESYSTEM << 8) | SMB2_FILE_FS_VOLUME_INFORMATION:
        {
            auto* v = static_cast<smb2_file_fs_volume_info*>(o);
            p->fields.emplace_back("creation_time", tv_to_filetime(v->creation_time));
            p->fields.emplace_back("volume_serial_number", v->volume_serial_number);
            p->fields.emplace_back("supports_objects", v->supports_objects);
            p->text_fields.emplace_back("volume_label", v->volume_label ? reinterpret_cast<const char*>(v->volume_label) : "");
            break;
        }
        case (SMB2_0_INFO_FILESYSTEM << 8) | SMB2_FILE_FS_SIZE_INFORMATION:
        {
            auto* z = static_cast<smb2_file_fs_size_info*>(o);
            p->fields.emplace_back("total_allocation_units", z->total_allocation_units);
            p->fields.emplace_back("available_allocation_units", z->available_allocation_units);
            p->fields.emplace_back("sectors_per_allocation_unit", z->sectors_per_allocation_unit);
            p->fields.emplace_back("bytes_per_sector", z->bytes_per_sector);
            break;
        }
        case (SMB2_0_INFO_FILESYSTEM << 8) | SMB2_FILE_FS_FULL_SIZE_INFORMATION:
        {
            auto* z = static_cast<smb2_file_fs_full_size_info*>(o);
            p->fields.emplace_back("total_allocation_units", z->total_allocation_units);
            p->fields.emplace_back("caller_available_allocation_units", z->caller_available_allocation_units);
            p->fields.emplace_back("actual_available_allocation_units", z->actual_available_allocation_units);
            p->fields.emplace_back("sectors_per_allocation_unit", z->sectors_per_allocation_unit);
            p->fields.emplace_back("bytes_per_sector", z->bytes_per_sector);
            break;
        }
        case (SMB2_0_INFO_FILESYSTEM << 8) | SMB2_FILE_FS_DEVICE_INFORMATION:
        {
            auto* d = static_cast<smb2_file_fs_device_info*>(o);
            p->fields.emplace_back("device_type", d->device_type);
            p->fields.emplace_back("characteristics", d->characteristics);
            break;
        }
        case (SMB2_0_INFO_FILESYSTEM << 8) | SMB2_FILE_FS_ATTRIBUTE_INFORMATION:
        {
            auto* f = static_cast<smb2_file_fs_attribute_info*>(o);
            p->fields.emplace_back("filesystem_attributes", f->filesystem_attributes);
            p->fields.emplace_back("maximum_component_name_length", f->maximum_component_name_length);
            p->text_fields.emplace_back("filesystem_name", f->filesystem_name ? reinterpret_cast<const char*>(f->filesystem_name) : "");
            break;
        }
        default:
            break;
        }
    }

    struct BreakEvent
    {
        bool lease = false;
        std::string key;                  // file id (oplock) or lease key (lease)
        uint8_t oplock_level = 0;         // oplock: the level the server allows from now on
        uint16_t epoch = 0;
        uint32_t flags = 0, current_state = 0, new_state = 0, reason = 0, access_hint = 0, share_hint = 0;
    };
    std::mutex m_break_mutex;
    std::deque<BreakEvent> m_breaks;      // bounded: the oldest is dropped past 256
    std::atomic<int> m_break_policy{0};

    // MS-SMB2 2.2.23.2: the client acknowledges a lease break only when the server sets this flag.
    static constexpr uint32_t LEASE_BREAK_ACK_REQUIRED = 0x01;

    // Runs inside smb2_service() with the GIL released: copy, never call Python.
    static void break_callback(smb2_context* smb2, int status, smb2_oplock_or_lease_break_reply* rep,
                               uint8_t* new_oplock_level, uint32_t* new_lease_state)
    {
        Session* self = static_cast<Session*>(smb2_get_opaque(smb2));
        if (!self || status != 0 || !rep)
        {
            return;
        }
        const int policy = self->m_break_policy.load();
        BreakEvent e;
        if (rep->break_type == SMB2_BREAK_TYPE_OPLOCK_NOTIFICATION)
        {
            e.key.assign(reinterpret_cast<const char*>(rep->lock.oplock.file_id), SMB2_FD_SIZE);
            e.oplock_level = rep->lock.oplock.oplock_level;
            // libsmb2 acknowledges oplock breaks itself as soon as this returns, so "manual" cannot apply.
            *new_oplock_level = (policy == 1) ? e.oplock_level : SMB2_OPLOCK_LEVEL_NONE;
        }
        else if (rep->break_type == SMB2_BREAK_TYPE_LEASE_NOTIFICATION)
        {
            const auto& l = rep->lock.lease;
            e.lease = true;
            e.key.assign(reinterpret_cast<const char*>(l.lease_key), SMB2_LEASE_KEY_SIZE);
            e.epoch = l.new_epoch;
            e.flags = l.flags;
            e.current_state = l.current_lease_state;
            e.new_state = l.new_lease_state;
            e.reason = l.break_reason;
            e.access_hint = l.access_mask_hint;
            e.share_hint = l.share_mask_hint;
            if (!(l.flags & LEASE_BREAK_ACK_REQUIRED) || policy == 2)
            {
                *new_lease_state = SMB2_LEASE_STATE_NO_AUTO_ACK;
            }
            else
            {
                *new_lease_state = (policy == 1) ? l.new_lease_state : SMB2_LEASE_NONE;
            }
        }
        else
        {
            return;                       // the server's answer to an acknowledgement: nothing to report
        }
        std::lock_guard<std::mutex> g(self->m_break_mutex);
        if (self->m_breaks.size() >= 256)
        {
            self->m_breaks.pop_front();
        }
        self->m_breaks.push_back(std::move(e));
    }

    std::unique_ptr<Pending> make_pending(Kind kind)
    {
        auto p = std::make_unique<Pending>();
        p->kind = kind;
        return p;
    }

    static void copy_file_id(const py::bytes& in, smb2_file_id out)
    {
        const std::string s = in;
        if (s.size() != SMB2_FD_SIZE)
        {
            throw py::value_error("file_id must be exactly 16 bytes");
        }
        std::memcpy(out, s.data(), SMB2_FD_SIZE);
    }

    uint64_t enqueue(std::unique_ptr<Pending> p, smb2_pdu* pdu)
    {
        if (!pdu)
        {
            raise_oserror(EIO, smb2_get_error(m_smb2));
        }
        smb2_queue_pdu(m_smb2, pdu);
        p->msg_id = smb2_get_pdu_message_id(m_smb2, pdu);
        const uint64_t id = m_next_id++;
        m_pending[id] = std::move(p);
        return id;
    }

    // Runs inside smb2_service() with the GIL released: copy, never call Python.
    static void on_done(smb2_context* smb2, int status, void* command_data, void* cb_data)
    {
        Pending* p = static_cast<Pending*>(cb_data);
        p->status = static_cast<uint32_t>(status);
        if (status == 0 && command_data)
        {
            switch (p->kind)
            {
            case KIND_CREATE:
            {
                auto* r = static_cast<smb2_create_reply*>(command_data);
                p->file_id.assign(reinterpret_cast<const char*>(r->file_id), SMB2_FD_SIZE);
                p->oplock = r->oplock_level;
                p->rflags = r->flags;
                p->create_action = r->create_action;
                p->file_attributes = r->file_attributes;
                p->times[0] = r->creation_time;
                p->times[1] = r->last_access_time;
                p->times[2] = r->last_write_time;
                p->times[3] = r->change_time;
                p->alloc = r->allocation_size;
                p->eof = r->end_of_file;
                if (r->create_context && r->create_context_length)
                {
                    p->blob.assign(reinterpret_cast<const char*>(r->create_context), r->create_context_length);
                }
                break;
            }
            case KIND_IOCTL:
            {
                auto* r = static_cast<smb2_ioctl_reply*>(command_data);
                p->ctl_code = r->ctl_code;
                if (r->output && r->output_count)
                {
                    p->blob.assign(static_cast<const char*>(r->output), r->output_count);
                }
                break;
            }
            case KIND_NOTIFY:
            {
                auto* r = static_cast<smb2_change_notify_reply*>(command_data);
                if (r->output && r->output_buffer_length)
                {
                    smb2_iovec vec;
                    vec.buf = r->output;
                    vec.len = r->output_buffer_length;
                    auto* fnc = static_cast<smb2_file_notify_change_information*>(
                        calloc(1, sizeof(smb2_file_notify_change_information)));
                    if (!fnc)
                    {
                        p->status = SMB2_STATUS_INSUFFICIENT_RESOURCES;
                    }
                    else if (smb2_decode_filenotifychangeinformation(smb2, fnc, &vec, 0) == 0)
                    {
                        for (auto* c = fnc; c; c = c->next)
                        {
                            p->changes.emplace_back(c->action, c->name ? c->name : "");
                        }
                    }
                    else
                    {
                        p->status = SMB2_STATUS_INVALID_NETWORK_RESPONSE;
                    }
                    if (fnc)
                    {
                        free_smb2_file_notify_change_information(smb2, fnc);
                    }
                }
                break;
            }
            case KIND_QUERY_INFO:
            {
                auto* r = static_cast<smb2_query_info_reply*>(command_data);
                if (r->output_buffer)
                {
                    fill_query_info(p, r->output_buffer);
                }
                break;
            }
            case KIND_READ:
            {
                auto* r = static_cast<smb2_read_reply*>(command_data);
                p->count = std::min<uint32_t>(r->data_length, static_cast<uint32_t>(p->keep.size()));
                break;
            }
            case KIND_WRITE:
                p->count = static_cast<smb2_write_reply*>(command_data)->count;
                break;
            case KIND_QUERY_SECURITY:
            {
                // The raw API hands the decoded descriptor to the callback, which must free it.
                auto* r = static_cast<smb2_query_info_reply*>(command_data);
                if (r->output_buffer)
                {
                    p->sd = copy_sd(static_cast<const smb2_security_descriptor*>(r->output_buffer));
                    smb2_free_data(smb2, r->output_buffer);
                    r->output_buffer = nullptr;
                }
                break;
            }
            case KIND_QUERY_DIR:
            {
                auto* r = static_cast<smb2_query_directory_reply*>(command_data);
                if (r->output_buffer && r->output_buffer_length)
                {
                    p->blob.assign(reinterpret_cast<const char*>(r->output_buffer), r->output_buffer_length);
                }
                break;
            }
            default:
                break;
            }
        }
        p->done = true;
    }

    std::vector<uint64_t> done_ids() const
    {
        std::vector<uint64_t> v;
        for (const auto& kv : m_pending)
        {
            if (kv.second->done)
            {
                v.push_back(kv.first);
            }
        }
        return v;
    }

    std::vector<uint64_t> newly_done(const std::vector<uint64_t>& before) const
    {
        std::vector<uint64_t> now = done_ids(), out;
        std::set_difference(now.begin(), now.end(), before.begin(), before.end(), std::back_inserter(out));
        return out;
    }

    // One poll(2) + smb2_service() round, GIL released while blocking.
    void service_once(int timeout_ms)
    {
        if (m_broken)
        {
            raise_oserror(ECONNRESET, "connection is broken; disconnect and reconnect");
        }
        PollFd pfd;
        std::memset(&pfd, 0, sizeof(pfd));
        const t_socket sock = smb2_get_fd(m_smb2);
#ifdef _WIN32
        if (sock == INVALID_SOCKET)
#else
        if (sock < 0)
#endif
        {
            raise_oserror(ENOTCONN, "no socket");
        }
        pfd.fd = sock;
        pfd.events = static_cast<short>(smb2_which_events(m_smb2));
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = poll_socket(&pfd, timeout_ms);
        }
#ifdef _WIN32
        if (rc < 0)
        {
            raise_oserror(EIO, "WSAPoll failed");
        }
#else
        if (rc < 0 && errno != EINTR)
        {
            raise_oserror(errno, "poll failed");
        }
#endif
        if (PyErr_CheckSignals() != 0)
        {
            throw py::error_already_set();   // KeyboardInterrupt etc.
        }
        if (rc <= 0 || pfd.revents == 0)
        {
            return;
        }
        int sr;
        {
            py::gil_scoped_release nogil;
            m_servicing = true;
            sr = smb2_service(m_smb2, pfd.revents);
            m_servicing = false;
        }
        if (sr < 0)
        {
            m_broken = true;
            raise_oserror(ECONNRESET, smb2_get_error(m_smb2));
        }
        // Nobody holds the id of a CANCEL request, so drop it once it has completed.
        for (auto it = m_pending.begin(); it != m_pending.end();)
        {
            if (it->second->kind == KIND_CANCEL && it->second->done)
            {
                it = m_pending.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }

    void require_idle_connected() const
    {
        require_connected();
        if (m_servicing)
        {
            throw std::runtime_error("session is being serviced by another thread; use one thread per Session");
        }
        if (m_broken)
        {
            raise_oserror(ECONNRESET, "connection is broken; disconnect and reconnect");
        }
    }

    void require_context() const
    {
        if (!m_smb2) raise_oserror(EBADF, "session is closed");
    }
    void require_connected() const
    {
        require_context();
        if (!m_connected) raise_oserror(ENOTCONN, "not connected");
    }

    // libsmb2 returns -errno on failure.
    void check(int rc) const
    {
        if (rc < 0)
        {
            raise_oserror(-rc, smb2_get_error(m_smb2));
        }
    }

    smb2fh* open(const std::string& path, int flags)
    {
        smb2fh* fh;
        {
            py::gil_scoped_release nogil;
            fh = smb2_open(m_smb2, path.c_str(), flags);
        }
        if (!fh)
        {
            // smb2_open does not return an errno; the message carries the NT status.
            const std::string msg = smb2_get_error(m_smb2);
            int err = EIO;
            if (msg.find("NO_SUCH_FILE") != std::string::npos || msg.find("OBJECT_NAME_NOT_FOUND") != std::string::npos
                || msg.find("OBJECT_PATH_NOT_FOUND") != std::string::npos)
            {
                err = ENOENT;
            }
            else if (msg.find("ACCESS_DENIED") != std::string::npos)
            {
                err = EACCES;
            }
            raise_oserror(err, msg);
        }
        return fh;
    }

    void close_quietly(smb2fh* fh)
    {
        py::gil_scoped_release nogil;
        smb2_close(m_smb2, fh);
    }

    void simple(int (*fn)(smb2_context*, const char*), const std::string& path)
    {
        require_connected();
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = fn(m_smb2, path.c_str());
        }
        check(rc);
    }

    static py::dict stat_to_dict(const smb2_stat_64& st)
    {
        py::dict d;
        d["type"] = st.smb2_type == SMB2_TYPE_DIRECTORY ? "directory" : (st.smb2_type == SMB2_TYPE_LINK ? "link" : "file");
        d["size"] = st.smb2_size;
        d["nlink"] = st.smb2_nlink;
        d["inode"] = st.smb2_ino;
        d["atime"] = st.smb2_atime;
        d["mtime"] = st.smb2_mtime;
        d["ctime"] = st.smb2_ctime;
        d["btime"] = st.smb2_btime;
        return d;
    }
};

PYBIND11_MODULE(_libsmb2, m)
{
    m.doc() = "Python bindings for libsmb2";
#ifdef _WIN32
    // libsmb2 opens sockets itself, so Winsock must be started first (calls are reference counted).
    {
        WSADATA wsa;
        const int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
        if (rc != 0)
        {
            throw std::runtime_error("WSAStartup failed with error " + std::to_string(rc));
        }
    }
#endif
    // The event bits Session.events() uses, for event-loop integration (they differ between platforms).
    m.attr("POLLIN") = py::int_(static_cast<int>(POLLIN));
    m.attr("POLLOUT") = py::int_(static_cast<int>(POLLOUT));
    py::class_<Session>(m, "Session")
        .def(py::init<>())
        .def("connect", &Session::connect, py::arg("server"), py::arg("share"), py::arg("user"), py::arg("password"),
             py::arg("domain") = "", py::arg("signing") = 1, py::arg("encryption") = 0, py::arg("timeout") = 0)
        .def("disconnect", &Session::disconnect)
        .def_property("client_guid", &Session::client_guid, &Session::set_client_guid)
        .def("abort", &Session::abort)
        .def_property_readonly("connected", &Session::connected)
        .def("read_file", &Session::read_file, py::arg("path"))
        .def("write_file", &Session::write_file, py::arg("path"), py::arg("data"), py::arg("truncate") = true)
        .def("stat", &Session::stat, py::arg("path"))
        .def("listdir", &Session::listdir, py::arg("path") = "")
        .def("mkdir", &Session::mkdir, py::arg("path"))
        .def("rmdir", &Session::rmdir, py::arg("path"))
        .def("unlink", &Session::unlink, py::arg("path"))
        .def("rename", &Session::rename, py::arg("from_path"), py::arg("to_path"))
        // raw asynchronous layer
        .def("submit_create", &Session::submit_create, py::arg("path"), py::arg("desired_access"),
             py::arg("file_attributes"), py::arg("share_access"), py::arg("disposition"), py::arg("options"),
             py::arg("oplock"), py::arg("impersonation"), py::arg("contexts"))
        .def("submit_close", &Session::submit_close, py::arg("file_id"), py::arg("flags") = 0)
        .def("submit_notify", &Session::submit_notify, py::arg("file_id"), py::arg("flags"), py::arg("filter"),
             py::arg("output_len"))
        .def("submit_ioctl", &Session::submit_ioctl, py::arg("file_id"), py::arg("ctl_code"), py::arg("input"),
             py::arg("max_output"), py::arg("flags"))
        .def("submit_lock", &Session::submit_lock, py::arg("file_id"), py::arg("locks"), py::arg("sequence_number"),
             py::arg("sequence_index"))
        .def("submit_query_info", &Session::submit_query_info, py::arg("file_id"), py::arg("info_type"),
             py::arg("info_class"), py::arg("output_len"))
        .def("submit_set_basic", &Session::submit_set_basic, py::arg("file_id"), py::arg("creation"),
             py::arg("access"), py::arg("write"), py::arg("change"), py::arg("file_attributes"))
        .def("submit_set_eof", &Session::submit_set_eof, py::arg("file_id"), py::arg("end_of_file"))
        .def("submit_set_disposition", &Session::submit_set_disposition, py::arg("file_id"),
             py::arg("delete_on_close"))
        .def("submit_set_name", &Session::submit_set_name, py::arg("file_id"), py::arg("new_name"),
             py::arg("replace_if_exists"), py::arg("link"))
        .def("submit_query_security", &Session::submit_query_security, py::arg("file_id"),
             py::arg("additional_information"), py::arg("output_len"))
        .def("submit_set_security", &Session::submit_set_security, py::arg("file_id"),
             py::arg("additional_information"), py::arg("descriptor"))
        .def("submit_query_dir", &Session::submit_query_dir, py::arg("file_id"), py::arg("info_class"),
             py::arg("flags"), py::arg("pattern"), py::arg("output_len"), py::arg("file_index"))
        .def("submit_read", &Session::submit_read, py::arg("file_id"), py::arg("offset"), py::arg("length"))
        .def("submit_write", &Session::submit_write, py::arg("file_id"), py::arg("offset"), py::arg("data"),
             py::arg("flags") = 0)
        .def("submit_flush", &Session::submit_flush, py::arg("file_id"))
        .def("max_read_size", &Session::max_read_size)
        .def("max_write_size", &Session::max_write_size)
        .def("dialect", &Session::dialect)
        .def("events", &Session::events)
        .def("submit_echo", &Session::submit_echo)
        .def("submit_cancel", &Session::submit_cancel, py::arg("request_id"))
        .def("is_done", &Session::is_done, py::arg("request_id"))
        .def("pending_count", &Session::pending_count)
        .def("poll", &Session::poll, py::arg("timeout_ms") = 0)
        .def("take_breaks", &Session::take_breaks)
        .def_property("break_policy", &Session::break_policy, &Session::set_break_policy)
        .def("submit_lease_break_ack", &Session::submit_lease_break_ack, py::arg("lease_key"), py::arg("state"))
        .def("wait", &Session::wait, py::arg("request_id"), py::arg("timeout_ms") = -1)
        .def("take", &Session::take, py::arg("request_id"))
        .def("set_timeout", &Session::set_timeout, py::arg("seconds"))
        .def("fileno", &Session::fileno);
}
