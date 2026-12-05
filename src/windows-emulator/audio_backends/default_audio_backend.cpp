#include "../std_include.hpp"
#include <platform/audio_backend.hpp>

#if defined(OS_EMSCRIPTEN) && !defined(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
#include <emscripten.h>
#endif

namespace sogen
{
#if defined(OS_EMSCRIPTEN) && !defined(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
    namespace
    {
        // clang-format off
        EM_JS(void, submit_web_audio, (uint32_t stream, uint32_t sample_rate, uint16_t channels, uint16_t bits, bool is_float,
                                      const void* data, size_t size), {
            const offset = Number(data);
            const pcm = HEAPU8.slice(offset, offset + Number(size));
            postMessage({ type: 'sogen_audio', stream, sampleRate: sample_rate, channels, bits, isFloat: Boolean(is_float), pcm },
                        [pcm.buffer]);
        });

        EM_JS(void, close_web_audio, (uint32_t stream), {
            postMessage({ type: 'sogen_audio', stream });
        });
        // clang-format on

        class web_audio_output final : public audio_output
        {
          public:
            web_audio_output(const uint32_t stream, const audio_format format)
                : stream_(stream),
                  format_(format)
            {
            }

            ~web_audio_output() override
            {
                close_web_audio(this->stream_);
            }

            void submit(const void* data, const size_t size) override
            {
                submit_web_audio(this->stream_, this->format_.sample_rate, this->format_.channels, this->format_.bits_per_sample,
                                 this->format_.is_float, data, size);
            }

          private:
            uint32_t stream_;
            audio_format format_;
        };

        class web_audio_backend final : public audio_backend
        {
          public:
            std::unique_ptr<audio_output> open_output(const audio_format& format) override
            {
                return std::make_unique<web_audio_output>(++this->next_stream_, format);
            }

          private:
            uint32_t next_stream_{};
        };
    }
#endif

    std::unique_ptr<audio_backend> create_default_audio_backend()
    {
#if defined(__ANDROID__) && defined(SOGEN_HAS_AAUDIO)
        return create_aaudio_audio_backend();
#elif defined(SOGEN_HAS_SDL3)
        return create_sdl_audio_backend();
#elif defined(OS_EMSCRIPTEN) && !defined(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
        return std::make_unique<web_audio_backend>();
#else
        return std::make_unique<null_audio_backend>();
#endif
    }
}
