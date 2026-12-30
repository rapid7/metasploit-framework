# frozen_string_literal: true

module Rex
  module Ui
    ###
    #
    # Overrides Rex::Ui::Subscriber's handle-closing #init_ui and #reset_ui for
    # sub-channels and sub-clients that borrow their UI handles from a parent
    # console or session. Detaching clears local references without closing the
    # caller's shared user_input stream.
    #
    ###
    module BorrowedSubscriber
      # Attach borrowed input/output handles without closing prior shared handles.
      #
      # @param input [#gets, nil] Input handle borrowed from the parent console/session.
      # @param output [#print, nil] Output handle borrowed from the parent console/session.
      # @return [void]
      def init_ui(input = nil, output = nil)
        self.user_input = input
        self.user_output = output
      end

      # Detach borrowed input/output references without closing the shared input stream.
      #
      # @return [void]
      def reset_ui
        self.user_input = nil
        self.user_output = nil
      end
    end
  end
end
